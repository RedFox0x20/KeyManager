//! Takes the place of the agent of `GnuPG`.
//!
//! Our own keys are used here, under the same rules as for SSH. Everything else
//! goes to the real agent, which runs behind this one on a socket of its own.

use crate::access::{Caller, Denied, NoKey, Origin, Shared};
use crate::assuan::{
    LONGEST_PASSPHRASE, MOST_DATA, Refusal, data_lines, decode, read_line, read_option,
    read_secret_line, split,
};
use crate::destination::Bindings;
use crate::keys::{Held, Secret};
use crate::policy::Purpose;
use crate::protocol::GnupgStatus;
use crate::server::{Peer, ServeError, peer};
use crate::session::Wrapped;
use crate::sexp::{Sexp, list};
use crate::socket::Socket;
use km_pgp::message::{SHA1, broken_hash};
use km_pgp::raw::{Encrypted, Numbers, Part, with_sign};
use km_pgp::remote::RawSignature;
use km_platform::tools::background_command;
use secrecy::SecretString;
use std::collections::HashSet;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener as Passed;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

/// Time for the real agent to start and to greet.
const PATIENCE: Duration = Duration::from_secs(10);
/// Wait before the next connection after one failed.
const BREAK: Duration = Duration::from_millis(200);

/// Hands the sockets over. The program expects them behind the usual three, and
/// checks that they are meant for this process. `GnuPG` 2.5.3 gave the option for
/// this another name, and refuses the old one.
const START: &str = r#"
exec 3<&0 4<&1 5<&2 </dev/null >/dev/null 2>&1
case $("$0" --dump-options) in
  *--deprecated-supervised*) mode=--deprecated-supervised ;;
  *) mode=--supervised ;;
esac
export LISTEN_PID=$$ LISTEN_FDS=3 LISTEN_FDNAMES=std:extra:ssh
exec "$0" "$mode"
"#;

/// Where to stand in for the agent of `GnuPG`.
#[derive(Debug)]
pub struct Setup {
    /// Where `gpg` looks for its agent.
    pub socket: PathBuf,
    /// The socket for other computers, which can only sign and decrypt.
    pub extra: Option<PathBuf>,
    /// Where SSH programs look for the keys of `GnuPG`. Nothing is opened there,
    /// but an agent that the user joined under this name is the real one.
    pub ssh: Option<PathBuf>,
    /// These two sockets, if a service manager has opened them already.
    pub passed: [Option<Passed>; 2],
    /// A directory of ours for the sockets of the real agent.
    pub directory: PathBuf,
    /// The real `gpg-agent`.
    pub program: PathBuf,
    /// Where it keeps its keys, or `None` for the usual place.
    pub home: Option<PathBuf>,
}

/// Sockets that a service manager has opened for us although we cannot serve
/// `GnuPG`. Programs are told so. Otherwise they would wait for ever, since the
/// service manager goes on listening.
#[derive(Debug, Default)]
pub struct Broken {
    /// The one that `gpg` looks for, and the one for other computers.
    pub passed: [Option<Passed>; 2],
    /// Why we cannot serve them.
    pub problem: String,
}

/// The sockets of the real agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Door {
    Main,
    /// For other computers.
    Extra,
    /// For SSH programs.
    Ssh,
}

/// The real agent. It is started when it is needed.
pub(crate) struct Real {
    setup: Setup,
    process: tokio::sync::Mutex<Option<Child>>,
}

/// How often to try to reach the agent of `GnuPG`.
const ATTEMPTS: u32 = 20;

fn hung_up(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

impl Real {
    fn socket(&self, door: Door) -> PathBuf {
        let name = match door {
            Door::Main => "S.gpg-agent",
            Door::Extra => "S.extra",
            Door::Ssh => "S.ssh",
        };
        self.setup.directory.join(name)
    }

    fn start(&self) -> io::Result<Child> {
        km_platform::fs::create_private_dir(&self.setup.directory)?;
        let listen = |door| -> io::Result<Stdio> {
            let socket = self.socket(door);
            match std::fs::remove_file(&socket) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let listener = std::os::unix::net::UnixListener::bind(socket)?;
            Ok(OwnedFd::from(listener).into())
        };
        let mut command = background_command("/bin/sh");
        if let Some(home) = &self.setup.home {
            command.env("GNUPGHOME", home);
        }
        command
            .args(["-c", START])
            .arg(&self.setup.program)
            .stdin(listen(Door::Main)?)
            .stdout(listen(Door::Extra)?)
            .stderr(listen(Door::Ssh)?)
            .spawn()
    }

    /// Connects, and starts the agent if necessary.
    async fn open(&self, door: Door) -> io::Result<UnixStream> {
        let mut process = self.process.lock().await;
        // One from an earlier run of ours may still be there.
        if let Ok(stream) = UnixStream::connect(self.socket(door)).await {
            return Ok(stream);
        }
        if let Some(mut old) = process.take() {
            // It has ended or does not listen any more.
            let _ = old.kill();
            let _ = old.wait();
        }
        *process = Some(self.start()?);
        UnixStream::connect(self.socket(door)).await
    }

    /// Connects an SSH program.
    pub(crate) async fn ssh(&self) -> io::Result<UnixStream> {
        self.open(Door::Ssh).await
    }

    /// Connects, and returns the greeting too.
    async fn connect(&self, extra: bool) -> io::Result<(Vec<u8>, Upstream)> {
        let door = if extra { Door::Extra } else { Door::Main };
        let mut attempt = 1;
        loop {
            match self.greet(door).await {
                // An agent that was just told to end still accepts connections, but
                // hangs up. Another one is started as soon as it is gone.
                Err(error) if attempt < ATTEMPTS && hung_up(&error) => attempt += 1,
                result => return result,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn greet(&self, door: Door) -> io::Result<(Vec<u8>, Upstream)> {
        let stream = self.open(door).await?;
        let (input, output) = stream.into_split();
        let mut input = BufReader::new(input);
        let greeting = tokio::time::timeout(PATIENCE, read_line(&mut input)).await??;
        let greeting = greeting.ok_or(io::ErrorKind::UnexpectedEof)?;
        Ok((greeting, Upstream { input, output }))
    }

    /// Ends the agent, but only if we have started it.
    async fn stop(&self) {
        let Some(mut process) = self.process.lock().await.take() else {
            return;
        };
        if let Ok(mut stream) = UnixStream::connect(self.socket(Door::Main)).await {
            // Asked, it ends its own helpers as well.
            let _ = stream.write_all(b"KILLAGENT\n").await;
            for _ in 0..20 {
                if matches!(process.try_wait(), Ok(Some(_))) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let _ = process.kill();
        let _ = process.wait();
    }
}

struct Upstream {
    input: BufReader<OwnedReadHalf>,
    output: OwnedWriteHalf,
}

/// What a program does with one of our keys.
struct Chosen {
    /// Name of the key in the agent.
    id: Vec<u8>,
    part: Part,
}

/// What a program wants to do with the key.
#[derive(Clone)]
struct Wish<'a> {
    purpose: Purpose,
    data: &'a [u8],
    /// Whether the signature will use SHA-1.
    sha1: bool,
}

/// How a program wants the user to be asked, as with `gpg --pinentry-mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pinentry {
    Ask,
    /// Not at all, as if the user had refused.
    Cancel,
    /// Not at all, which is an error.
    Error,
    /// The program sends the passphrase itself.
    Loopback,
}

struct Client {
    shared: Arc<Shared>,
    program: Option<String>,
    /// Whether another computer may be at the other end.
    extra: bool,
    socket: PathBuf,
    input: BufReader<OwnedReadHalf>,
    output: OwnedWriteHalf,
    upstream: Option<Upstream>,
    chosen: Option<Chosen>,
    digest: Option<(u8, Vec<u8>)>,
    /// As in the agent of `GnuPG`, this outlasts a `RESET`.
    pinentry: Pinentry,
}

/// Why a command is refused while our agent is locked. The real agent knows nothing
/// of this, so none of the others may reach it.
fn refuse_locked(command: &str, arguments: &[String]) -> Option<Refusal> {
    match command {
        "OPTION" | "RESET" | "NOP" | "BYE" => None,
        "GETINFO" if arguments == ["version"] => None,
        "HAVEKEY" | "KEYINFO" | "READKEY" | "SIGKEY" | "SETKEY" | "PKSIGN" | "PKDECRYPT" => {
            Some(Refusal::NoSecretKey)
        }
        _ => Some(Refusal::Forbidden),
    }
}

/// Whether another computer may not know this. The agent of `GnuPG` keeps it to
/// itself as well.
fn is_private(command: &str, arguments: &[String]) -> bool {
    match command {
        "HAVEKEY" => arguments.iter().any(|a| a.starts_with("--list")),
        "GETINFO" => matches!(arguments, [what] if what == "pid" || what == "socket_name"),
        "READKEY" => true,
        _ => false,
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let pairs = pairs.iter().map(|[high, low]| {
        let byte = digit(*high)? << 4 | digit(*low)?;
        u8::try_from(byte).ok()
    });
    rest.is_empty().then(|| pairs.collect()).flatten()
}

/// Reads `[--hash=NAME | NUMBER] HEX`.
fn read_digest(arguments: &[String]) -> Option<(u8, Vec<u8>)> {
    let [algorithm, digest] = arguments else {
        return None;
    };
    let algorithm = match algorithm.strip_prefix("--hash=") {
        Some("sha224") => 11,
        Some("sha256") => 8,
        Some("sha384") => 9,
        Some("sha512") => 10,
        Some(_) => return None,
        None => algorithm.parse().ok()?,
    };
    Some((algorithm, unhex(digest)?))
}

fn write_public(part: &Part) -> Sexp {
    let number = |name, value: &Vec<u8>| list(name, [value.clone().into()]);
    let signed = |name, value: &Vec<u8>| number(name, &with_sign(value));
    let key = match &part.numbers {
        Numbers::Rsa { n, e } => {
            // As a number with a sign.
            let n = [&[0][..], n].concat();
            list("rsa", [number("n", &n), number("e", e)])
        }
        Numbers::Ecc { curve, q } => {
            let curve_name = list("curve", [curve.name.into()]);
            let q = number("q", q);
            match curve.name {
                "Ed25519" => list("ecc", [curve_name, list("flags", ["eddsa".into()]), q]),
                "Curve25519" => {
                    let flags = list("flags", ["djb-tweak".into()]);
                    list("ecc", [curve_name, flags, q])
                }
                _ => list("ecc", [curve_name, q]),
            }
        }
        Numbers::Dsa { p, q, g, y } => {
            let numbers = [
                signed("p", p),
                signed("q", q),
                signed("g", g),
                signed("y", y),
            ];
            list("dsa", numbers)
        }
        Numbers::Elgamal { p, g, y } => {
            list("elg", [signed("p", p), signed("g", g), signed("y", y)])
        }
    };
    list("public-key", [key])
}

fn write_signature(part: &Part, signature: &RawSignature) -> Option<Sexp> {
    let number = |name, value: &Vec<u8>| list(name, [value.clone().into()]);
    let signature = match (&part.numbers, &signature.parts[..]) {
        (Numbers::Rsa { .. }, [s]) => list("rsa", [number("s", s)]),
        (Numbers::Ecc { curve, .. }, [r, s]) if curve.name == "Ed25519" => {
            // Always whole, although our numbers have no zeros in front.
            let whole = |part: &Vec<u8>| {
                let mut whole = vec![0; 32_usize.saturating_sub(part.len())];
                whole.extend_from_slice(part);
                whole
            };
            list("eddsa", [number("r", &whole(r)), number("s", &whole(s))])
        }
        (Numbers::Ecc { .. }, [r, s]) => list("ecdsa", [number("r", r), number("s", s)]),
        (Numbers::Dsa { .. }, [r, s]) => list("dsa", [number("r", r), number("s", s)]),
        _ => return None,
    };
    Some(list("sig-val", [signature]))
}

/// Reads the data to decrypt, and the session key that the result shall open if
/// the program wants that.
fn read_encrypted(data: &[u8], unwrap: bool) -> Option<(Encrypted, Option<Wrapped>)> {
    let data = Sexp::parse(data)?;
    if unwrap {
        let data = data.is_named("enc-val").then(|| data.find("ecc"))??;
        return Some((read_point(data)?, Some(Wrapped::read(data)?)));
    }
    if !data.is_named("enc-val") {
        return None;
    }
    let number = |list: &Sexp, name| {
        let number = list.find(name)?.value()?;
        let zeros = number.iter().take_while(|byte| **byte == 0).count();
        Some(number.get(zeros..)?.to_vec())
    };
    if let Some(number) = data.find("rsa").and_then(|rsa| number(rsa, "a")) {
        return Some((Encrypted::Rsa(number), None));
    }
    if let Some(elgamal) = data.find("elg") {
        let (a, b) = (number(elgamal, "a")?, number(elgamal, "b")?);
        return Some((Encrypted::Elgamal { a, b }, None));
    }
    Some((read_point(data.find("ecdh")?)?, None))
}

fn read_point(data: &Sexp) -> Option<Encrypted> {
    let point = data.find("e")?.value()?;
    Some(Encrypted::Ecdh(if point.len() == 32 {
        [&[0x40], point].concat()
    } else {
        point.to_vec()
    }))
}

/// The line with its end. Written at once, so that no line waits for the rest of it.
/// This can be a passphrase or the key of a message.
fn whole(line: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut whole = Zeroizing::new(Vec::with_capacity(line.len() + 1));
    whole.extend_from_slice(line);
    whole.push(b'\n');
    whole
}

impl Client {
    async fn say(&mut self, line: &[u8]) -> io::Result<()> {
        self.output.write_all(&whole(line)).await
    }

    async fn refuse(&mut self, reason: Refusal) -> io::Result<()> {
        self.say(reason.line().as_bytes()).await
    }

    /// Answers with data.
    async fn give(&mut self, data: &[u8]) -> io::Result<()> {
        let lines = data_lines(data);
        self.output.write_all(&lines).await?;
        self.say(b"OK").await
    }

    /// The next line of the real agent. Ends the connection when the program is
    /// gone, so that no question for it stays open. A line that can be `secret`
    /// leaves nothing behind, but takes longer to read.
    async fn hear(&mut self, secret: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        let gone = || io::Error::from(io::ErrorKind::UnexpectedEof);
        let upstream = self.upstream.as_mut().ok_or_else(gone)?;
        let input = &mut upstream.input;
        let mut line = std::pin::pin!(async {
            if secret {
                read_secret_line(input).await
            } else {
                Ok(read_line(input).await?.map(Zeroizing::new))
            }
        });
        let mut watching = true;
        loop {
            tokio::select! {
                line = &mut line => return line?.ok_or_else(gone),
                more = self.input.fill_buf(), if watching => {
                    if more?.is_empty() {
                        return Err(gone());
                    }
                    watching = false;
                }
            }
        }
    }

    async fn tell(&mut self, line: &[u8]) -> io::Result<()> {
        let upstream = self.upstream.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        upstream.output.write_all(&whole(line)).await
    }

    fn is_locked(&self) -> bool {
        self.shared.state().locked.is_some()
    }

    /// Lets the real agent do it. Returns its last line, which is not passed on,
    /// and the lines before if `keep` is set.
    async fn ask_real(&mut self, line: &[u8], keep: bool) -> io::Result<Vec<Zeroizing<Vec<u8>>>> {
        let (command, arguments) = split(line);
        let refusal = refuse_locked(&command, &arguments);
        // If our agent is locked in the meantime, the connection ends, which also
        // ends the work of the real one.
        let check = |client: &Self| match refusal {
            Some(_) if client.is_locked() => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            _ => Ok(()),
        };
        check(self)?;
        // The other commands do not tell anything about a message.
        let secret = !matches!(
            &command[..],
            "OPTION" | "RESET" | "NOP" | "GETINFO" | "HAVEKEY" | "KEYINFO" | "READKEY" | "LEARN"
        );
        self.tell(line).await?;
        let mut kept = Vec::new();
        loop {
            let answer = self.hear(secret).await?;
            check(self)?;
            if answer.starts_with(b"INQUIRE ") {
                self.say(&answer).await?;
                loop {
                    let gone = io::ErrorKind::UnexpectedEof;
                    // Anything else can be a passphrase.
                    let line = if *answer == b"INQUIRE CIPHERTEXT" {
                        read_line(&mut self.input).await?.map(Zeroizing::new)
                    } else {
                        read_secret_line(&mut self.input).await?
                    };
                    let line = line.ok_or(gone)?;
                    check(self)?;
                    self.tell(&line).await?;
                    if matches!(&line[..], b"END" | b"CAN") {
                        break;
                    }
                }
                continue;
            }
            let ends =
                *answer == b"OK" || answer.starts_with(b"OK ") || answer.starts_with(b"ERR ");
            if ends || keep {
                kept.push(answer);
            } else {
                self.say(&answer).await?;
            }
            if ends {
                return Ok(kept);
            }
        }
    }

    async fn relay(&mut self, line: &[u8]) -> io::Result<()> {
        if self.upstream.is_none() {
            return self.refuse(Refusal::NoAgent).await;
        }
        for line in self.ask_real(line, false).await? {
            self.say(&line).await?;
        }
        Ok(())
    }

    /// Our parts, with whether they work without the passphrase.
    fn parts(&self) -> Vec<(Chosen, bool)> {
        let can_ask = self.shared.approver.can_ask();
        // The program can unlock those that have a passphrase, but no cards.
        let sends = self.pinentry == Pinentry::Loopback;
        let can_unlock = |key: &Held| can_ask || (sends && key.card().is_none());
        let state = self.shared.state();
        let keys = state.keys.iter().filter(|_| state.locked.is_none());
        keys.filter(|key| key.secret.is_some() || can_unlock(key))
            .flat_map(|key| {
                key.parts.iter().map(|part| {
                    let id = key.id.clone();
                    let part = part.clone();
                    (Chosen { id, part }, key.secret.is_some())
                })
            })
            .collect()
    }

    fn find(&self, keygrip: &str) -> Option<(Chosen, bool)> {
        let mut parts = self.parts().into_iter();
        parts.find(|(chosen, _)| chosen.part.keygrip.eq_ignore_ascii_case(keygrip))
    }

    async fn have_key(&mut self, line: &[u8], arguments: &[String]) -> io::Result<()> {
        let lists = arguments.iter().any(|a| a.starts_with("--list"));
        if !lists {
            if arguments.iter().any(|keygrip| self.find(keygrip).is_some()) {
                return self.say(b"OK").await;
            }
            return self.relay(line).await;
        }
        let mut found = HashSet::new();
        let mut all = Vec::new();
        let mut add = |keygrip: Vec<u8>| {
            if found.insert(keygrip.clone()) {
                all.extend(keygrip);
            }
        };
        for (chosen, _) in self.parts() {
            unhex(&chosen.part.keygrip).into_iter().for_each(&mut add);
        }
        if self.upstream.is_some() {
            let lines = self.ask_real(line, true).await?;
            let data = lines.iter().filter_map(|line| line.strip_prefix(b"D "));
            let data: Vec<u8> = data.flat_map(decode).collect();
            let (keygrips, _) = data.as_chunks::<20>();
            keygrips.iter().map(|k| k.to_vec()).for_each(add);
        }
        if all.is_empty() {
            return self.refuse(Refusal::NoSecretKey).await;
        }
        self.give(&all).await
    }

    async fn key_info(&mut self, line: &[u8], arguments: &[String]) -> io::Result<()> {
        let describe = |(chosen, ready): (Chosen, bool)| {
            let ready = if ready { '1' } else { '-' };
            format!("S KEYINFO {} D - - {ready} P - - -", chosen.part.keygrip)
        };
        let is_data = arguments.iter().any(|argument| argument == "--data");
        let lists = |a: &String| a.starts_with("--list") || a.starts_with("--ssh-list");
        if self.extra && arguments.iter().any(lists) {
            // An empty list, as from the agent of `GnuPG`.
            return self.say(b"OK").await;
        }
        if arguments.iter().any(|a| a.starts_with("--list")) && !is_data {
            let ours: Vec<_> = self.parts().into_iter().map(describe).collect();
            for line in &ours {
                self.say(line.as_bytes()).await?;
            }
            if self.upstream.is_some() {
                let last = self.ask_real(line, false).await?;
                if ours.is_empty() {
                    for line in last {
                        self.say(&line).await?;
                    }
                    return Ok(());
                }
            }
            return self.say(b"OK").await;
        }
        let key = arguments.last().and_then(|keygrip| self.find(keygrip));
        match key.map(describe) {
            Some(info) => {
                self.say(info.as_bytes()).await?;
                self.say(b"OK").await
            }
            None => self.relay(line).await,
        }
    }

    /// Asks the user if necessary, like for SSH, or the program if it wants that.
    async fn authorize(&mut self, wish: Wish<'_>) -> io::Result<Result<(Secret, Part), Refusal>> {
        if self.pinentry == Pinentry::Ask {
            return Ok(self.ask_user(wish).await);
        }
        let denied = match self.try_alone(wish.clone(), None).await {
            Ok(found) => return Ok(Ok(found)),
            Err(denied) => denied,
        };
        Ok(Err(match (self.pinentry, denied) {
            (Pinentry::Loopback, Denied::Passphrase) => {
                let passphrase = match self.inquire_passphrase().await? {
                    Ok(passphrase) => passphrase,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                match self.try_alone(wish, Some(passphrase)).await {
                    Ok(found) => return Ok(Ok(found)),
                    Err(Denied::Passphrase) => Refusal::BadPassphrase,
                    Err(Denied::Refused) => Refusal::NoPinentry,
                }
            }
            (Pinentry::Cancel, _) => Refusal::Canceled,
            _ => Refusal::NoPinentry,
        }))
    }

    /// Uses the key without a question to the user.
    async fn try_alone(
        &self,
        wish: Wish<'_>,
        passphrase: Option<SecretString>,
    ) -> Result<(Secret, Part), Denied> {
        let chosen = self.chosen.as_ref().ok_or(Denied::Refused)?;
        let (caller, bindings) = (Arc::default(), Bindings::default());
        let from = self.origin(&caller, &bindings, &wish);
        let work = self
            .shared
            .authorize_alone(&chosen.id, wish.purpose, from, passphrase);
        Ok((work.await?, chosen.part.clone()))
    }

    fn origin<'a>(
        &self,
        caller: &'a Arc<Caller>,
        bindings: &'a Bindings,
        wish: &Wish<'a>,
    ) -> Origin<'a> {
        Origin {
            program: self.program.clone(),
            caller,
            bindings,
            data: wish.data,
            remote: self.extra,
            sha1: wish.sha1,
        }
    }

    async fn ask_user(&mut self, wish: Wish<'_>) -> Result<(Secret, Part), Refusal> {
        let chosen = self.chosen.as_ref().ok_or(Refusal::NoSecretKey)?;
        let (caller, bindings) = (Arc::default(), Bindings::default());
        let from = self.origin(&caller, &bindings, &wish);
        let input = &mut self.input;
        let gone = async {
            if input.fill_buf().await.is_ok_and(|more| !more.is_empty()) {
                // Further commands wait, and hide the end from now on.
                std::future::pending::<()>().await;
            }
        };
        let work = self.shared.authorize(&chosen.id, wish.purpose, from);
        let secret = self.shared.ask_for(&caller, work, gone).await;
        let secret = secret.map_err(|reason| match reason {
            NoKey::Unasked(_) => Refusal::NoPinentry,
            NoKey::Refused(_) => Refusal::Canceled,
        })?;
        Ok((secret, chosen.part.clone()))
    }

    /// Whether a signature with this algorithm is acceptable, before the user is
    /// asked for it.
    fn check_hash(&self, hash: u8) -> Result<(), Refusal> {
        if broken_hash(hash).is_none() {
            return Ok(());
        }
        let prefers_sha1 = |chosen: &Chosen| chosen.part.prefers_sha1();
        if hash != SHA1 || !self.chosen.as_ref().is_some_and(prefers_sha1) {
            return Err(Refusal::NotSupported);
        }
        // Others can move such a signature to another text, so another computer
        // must not get one.
        if self.extra {
            return Err(Refusal::Forbidden);
        }
        Ok(())
    }

    async fn sign(&mut self) -> io::Result<()> {
        let Some((hash, digest)) = self.digest.clone() else {
            return self.refuse(Refusal::NoData).await;
        };
        if let Err(refusal) = self.check_hash(hash) {
            return self.refuse(refusal).await;
        }
        let Some(id) = self.chosen.as_ref().map(|chosen| chosen.id.clone()) else {
            return self.refuse(Refusal::NoSecretKey).await;
        };
        let sha1 = hash == SHA1;
        let wish = Wish {
            purpose: Purpose::OpenPgp,
            data: &digest,
            sha1,
        };
        let (secret, part) = match self.authorize(wish).await? {
            Ok(found) => found,
            Err(refusal) => return self.refuse(refusal).await,
        };
        let work = move || {
            let signature = match &secret {
                Secret::Pgp(key) => key.raw.sign(&part.fingerprint, hash, &digest).ok(),
                Secret::Card(key) => key.sign(&part.fingerprint, hash, &digest).ok(),
                _ => None,
            }?;
            write_signature(&part, &signature)
        };
        match tokio::task::spawn_blocking(work).await {
            Ok(Some(signature)) => {
                if sha1 {
                    self.shared.note_sha1(&id, Purpose::OpenPgp).await;
                }
                self.give(&signature.write()).await
            }
            _ => self.refuse(Refusal::NotSupported).await,
        }
    }

    /// Reads what the program wants to have decrypted.
    async fn inquire(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.say(format!("S INQUIRE_MAXLEN {MOST_DATA}").as_bytes())
            .await?;
        self.say(b"INQUIRE CIPHERTEXT").await?;
        let mut data = Vec::new();
        loop {
            let gone = io::ErrorKind::UnexpectedEof;
            let line = read_line(&mut self.input).await?.ok_or(gone)?;
            match line.strip_prefix(b"D ") {
                Some(piece) => data.extend(decode(piece)),
                None if line == b"END" => return Ok(Some(data)),
                None if line == b"CAN" => return Ok(None),
                None => {}
            }
            if data.len() > MOST_DATA {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }

    /// Lets the program send the passphrase, which is erased after its use.
    async fn inquire_passphrase(&mut self) -> io::Result<Result<SecretString, Refusal>> {
        self.say(format!("S INQUIRE_MAXLEN {LONGEST_PASSPHRASE}").as_bytes())
            .await?;
        self.say(b"INQUIRE PASSPHRASE").await?;
        // Growing would leave copies behind.
        let mut answer = Zeroizing::new(Vec::with_capacity(LONGEST_PASSPHRASE));
        let mut is_too_long = false;
        loop {
            let gone = io::ErrorKind::UnexpectedEof;
            let line = read_secret_line(&mut self.input).await?.ok_or(gone)?;
            match &line[..] {
                b"END" => break,
                b"CAN" => return Ok(Err(Refusal::Canceled)),
                line => {
                    let piece = line.strip_prefix(b"D ").unwrap_or_default();
                    let piece = Zeroizing::new(decode(piece));
                    // The rest is read all the same, or it would count as commands.
                    is_too_long |= answer.len() + piece.len() > LONGEST_PASSPHRASE;
                    if !is_too_long {
                        answer.extend_from_slice(&piece);
                    }
                }
            }
        }
        Ok(if is_too_long {
            Err(Refusal::TooMuchData)
        } else if answer.is_empty() {
            Err(Refusal::NoPassphrase)
        } else {
            // Our keys have no passphrases in other encodings.
            std::str::from_utf8(&answer)
                .map(SecretString::from)
                .map_err(|_| Refusal::BadPassphrase)
        })
    }

    async fn decrypt(&mut self, arguments: &[String]) -> io::Result<()> {
        // Since version 2.5, `gpg` leaves more of the work to the agent.
        let unwrap = arguments == ["--kem=PGP"];
        if !unwrap && arguments.iter().any(|a| a.starts_with("--")) {
            return self.refuse(Refusal::NotSupported).await;
        }
        let Some(data) = self.inquire().await? else {
            return self.refuse(Refusal::Canceled).await;
        };
        let Some((encrypted, wrapped)) = read_encrypted(&data, unwrap) else {
            return self.refuse(Refusal::BadData).await;
        };
        let wish = Wish {
            purpose: Purpose::OpenPgpDecrypt,
            data: &data,
            sha1: false,
        };
        let (secret, part) = match self.authorize(wish).await? {
            Ok(found) => found,
            Err(refusal) => return self.refuse(refusal).await,
        };
        let is_rsa = matches!(encrypted, Encrypted::Rsa(_));
        let work = move || {
            let opened = match &secret {
                Secret::Pgp(key) => key.raw.decrypt(&part.fingerprint, &encrypted).ok(),
                Secret::Card(key) => key.decrypt(&part.fingerprint, &encrypted).ok(),
                _ => None,
            }?;
            match wrapped {
                Some(wrapped) => wrapped.open(&opened),
                None => Some(opened),
            }
        };
        let Ok(Some(opened)) = tokio::task::spawn_blocking(work).await else {
            return self.refuse(Refusal::BadData).await;
        };
        if is_rsa {
            // The padding is gone already.
            self.say(b"S PADDING 0").await?;
        }
        let value = list("value", [opened.to_vec().into()]);
        self.give(&value.write()).await
    }

    /// Answers one command. Returns whether more may come.
    async fn answer(&mut self, line: &[u8]) -> io::Result<bool> {
        let (command, arguments) = split(line);
        if self.is_locked()
            && let Some(refusal) = refuse_locked(&command, &arguments)
        {
            self.refuse(refusal).await?;
            return Ok(true);
        }
        if self.extra && is_private(&command, &arguments) {
            self.refuse(Refusal::Forbidden).await?;
            return Ok(true);
        }
        match &command[..] {
            "BYE" => {
                self.say(b"OK closing connection").await?;
                return Ok(false);
            }
            "SIGKEY" | "SETKEY" => {
                self.digest = None;
                self.chosen = arguments
                    .last()
                    .and_then(|keygrip| self.find(keygrip))
                    .map(|(chosen, _)| chosen);
                match self.chosen {
                    Some(_) => self.say(b"OK").await?,
                    None => self.relay(line).await?,
                }
            }
            "OPTION" => self.option(line, &arguments).await?,
            "RESET" | "NOP" if self.upstream.is_none() => {
                self.reset(&command);
                self.say(b"OK").await?;
            }
            "RESET" => {
                self.reset(&command);
                self.relay(line).await?;
            }
            "HAVEKEY" => self.have_key(line, &arguments).await?,
            "KEYINFO" => self.key_info(line, &arguments).await?,
            "READKEY" => {
                let key = arguments.last().and_then(|keygrip| self.find(keygrip));
                match key {
                    // In another format, nobody asks for a key that is not in
                    // the real agent.
                    Some((chosen, _)) if !arguments.iter().any(|a| a.starts_with("--format")) => {
                        self.give(&write_public(&chosen.part).write()).await?;
                    }
                    _ => self.relay(line).await?,
                }
            }
            // The program describes the key, but we know it better.
            "SETKEYDESC" if self.chosen.is_some() => self.say(b"OK").await?,
            "SETHASH" if self.chosen.is_some() => {
                self.digest = read_digest(&arguments);
                match self.digest {
                    Some(_) => self.say(b"OK").await?,
                    None => self.refuse(Refusal::NotSupported).await?,
                }
            }
            "PKSIGN" if self.chosen.is_some() => self.sign().await?,
            "PKDECRYPT" if self.chosen.is_some() => self.decrypt(&arguments).await?,
            "GETINFO" if arguments == ["pid"] => {
                self.give(std::process::id().to_string().as_bytes()).await?;
            }
            "GETINFO" if arguments == ["socket_name"] => {
                let socket = self.socket.display().to_string();
                self.give(socket.as_bytes()).await?;
            }
            _ => self.relay(line).await?,
        }
        Ok(true)
    }

    /// Remembers how to ask the user. The real agent needs to know it too, for its
    /// own keys, and says no if its settings or the socket forbid it.
    async fn option(&mut self, line: &[u8], arguments: &[String]) -> io::Result<()> {
        let (name, value) = read_option(arguments);
        let wanted = (name == "pinentry-mode").then(|| match &*value.to_ascii_lowercase() {
            "ask" | "default" => Some(Pinentry::Ask),
            "cancel" => Some(Pinentry::Cancel),
            "error" => Some(Pinentry::Error),
            "loopback" => Some(Pinentry::Loopback),
            _ => None,
        });
        if self.upstream.is_some() {
            let lines = self.ask_real(line, false).await?;
            let is_fine = lines.last().is_some_and(|last| last.starts_with(b"OK"));
            // Another computer must never send passphrases, whatever the real agent
            // says.
            if let Some(Some(mode)) = wanted
                && is_fine
                && !self.extra
            {
                self.pinentry = mode;
            }
            for line in lines {
                self.say(&line).await?;
            }
            return Ok(());
        }
        match wanted {
            Some(_) if self.extra => self.refuse(Refusal::Forbidden).await,
            Some(None) => self.refuse(Refusal::InvalidValue).await,
            Some(Some(mode)) => {
                self.pinentry = mode;
                self.say(b"OK").await
            }
            None => self.say(b"OK").await,
        }
    }

    fn reset(&mut self, command: &str) {
        if command == "RESET" {
            self.chosen = None;
            self.digest = None;
        }
    }

    async fn serve(mut self, greeting: Option<Vec<u8>>) -> io::Result<()> {
        // The one of the real agent contains the number of its process.
        let greeting = greeting.filter(|_| !self.extra);
        let greeting = greeting.unwrap_or_else(|| b"OK Pleased to meet you".to_vec());
        self.say(&greeting).await?;
        while let Some(line) = read_line(&mut self.input).await? {
            // Empty lines and comments mean nothing.
            let ignored = line.is_empty() || line.starts_with(b"#");
            if !ignored && !self.answer(&line).await? {
                break;
            }
        }
        Ok(())
    }
}

/// The sockets, and the real agent behind them.
pub(crate) struct Service {
    main: Option<Socket>,
    extra: Option<Socket>,
    /// Sockets where programs learn only that this does not work, and why.
    refusing: [Option<(UnixListener, String)>; 2],
    /// `None` if we serve nothing.
    real: Option<Arc<Real>>,
}

/// What another computer learns. The real reason can contain paths.
const NO_SERVICE: &str = "this agent cannot serve GnuPG";

/// Opens a socket. If that fails, programs that wait at the one that the service
/// manager `passed` are told so. `extra` is for the one for other computers.
async fn open(
    path: &Path,
    passed: Option<Passed>,
    extra: bool,
) -> Result<Socket, (String, Option<(UnixListener, String)>)> {
    let spare = passed.as_ref().and_then(|passed| passed.try_clone().ok());
    Socket::open(path, passed).await.map_err(|error| {
        let problem = match error {
            ServeError::AlreadyRunning => "the agent of GnuPG is running".to_owned(),
            error => error.to_string(),
        };
        let refusing = refuse(spare, if extra { NO_SERVICE } else { &problem });
        (problem, refusing)
    })
}

fn refuse(passed: Option<Passed>, problem: &str) -> Option<(UnixListener, String)> {
    let passed = passed?;
    passed.set_nonblocking(true).ok()?;
    let listener = UnixListener::from_std(passed).ok()?;
    // The end of a line would end the answer.
    let problem = problem.replace(['\r', '\n'], " ");
    Some((listener, problem))
}

impl Service {
    /// Opens the sockets, and tells what does not work. Without the main one,
    /// nothing is served. The one for other computers can be missing.
    pub async fn open(setup: Result<Setup, Broken>) -> (Self, GnupgStatus) {
        let mut service = Self {
            main: None,
            extra: None,
            refusing: [None, None],
            real: None,
        };
        let mut status = GnupgStatus::default();
        let mut setup = match setup {
            Ok(setup) => setup,
            Err(Broken { passed, problem }) => {
                let address = passed[0].as_ref().and_then(|main| main.local_addr().ok());
                let path = address.as_ref().and_then(|address| address.as_pathname());
                status.socket = path.map(Path::to_owned).unwrap_or_default();
                let [main, extra] = passed;
                service.refusing = [refuse(main, &problem), refuse(extra, NO_SERVICE)];
                status.problem = Some(problem);
                return (service, status);
            }
        };
        let [main, extra] = std::mem::take(&mut setup.passed);
        status.socket.clone_from(&setup.socket);
        match open(&setup.socket, main, false).await {
            Ok(socket) => service.main = Some(socket),
            Err((problem, refusing)) => {
                service.refusing = [refusing, refuse(extra, NO_SERVICE)];
                status.problem = Some(problem);
                return (service, status);
            }
        }
        if let Some(path) = &setup.extra {
            match open(path, extra, true).await {
                Ok(socket) => service.extra = Some(socket),
                Err((problem, refusing)) => {
                    service.refusing[1] = refusing;
                    status.extra_problem = Some(problem);
                }
            }
        }
        status.ssh.clone_from(&setup.ssh);
        let process = tokio::sync::Mutex::default();
        service.real = Some(Arc::new(Real { setup, process }));
        (service, status)
    }

    /// The real agent, and the name under which SSH programs know it.
    pub fn for_ssh(&self) -> Option<(PathBuf, Arc<Real>)> {
        let real = self.real.as_ref()?;
        Some((real.setup.ssh.clone()?, Arc::clone(real)))
    }

    async fn accept(socket: &Socket, extra: bool, shared: &Arc<Shared>, real: &Arc<Real>) {
        loop {
            let Ok((stream, _)) = socket.listener.accept().await else {
                tokio::time::sleep(BREAK).await;
                continue;
            };
            let Peer { program, stranger } = peer(&stream);
            if stranger {
                continue;
            }
            let (input, output) = stream.into_split();
            let mut client = Client {
                shared: Arc::clone(shared),
                program,
                extra,
                socket: socket.path.clone(),
                input: BufReader::new(input),
                output,
                upstream: None,
                chosen: None,
                digest: None,
                pinentry: Pinentry::Ask,
            };
            let real = Arc::clone(real);
            tokio::spawn(async move {
                client.shared.refresh().await;
                // Without it, our own keys still work.
                let (greeting, upstream) = real.connect(extra).await.ok().unzip();
                client.upstream = upstream;
                // An error means that one of the programs is gone.
                let _ = client.serve(greeting).await;
            });
        }
    }

    /// Tells each program the reason why it cannot be served.
    async fn turn_away((listener, problem): &(UnixListener, String)) {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let line = format!("{} {problem}\n", Refusal::NoAgent.line());
                    let _ = stream.write_all(line.as_bytes()).await;
                }
                Err(_) => tokio::time::sleep(BREAK).await,
            }
        }
    }

    /// Serves programs. Never ends.
    pub async fn serve(&self, shared: &Arc<Shared>) {
        let main = self.main.as_ref().zip(self.real.as_ref());
        let main_work = main.map(|(socket, real)| Self::accept(socket, false, shared, real));
        let extra = self.extra.as_ref().zip(self.real.as_ref());
        let extra_work = extra.map(|(socket, real)| Self::accept(socket, true, shared, real));
        let [main, extra] = &self.refusing;
        tokio::join!(
            forever(main_work),
            forever(extra_work),
            forever(main.as_ref().map(Self::turn_away)),
            forever(extra.as_ref().map(Self::turn_away)),
        );
    }

    pub async fn close(&self) {
        for socket in [&self.main, &self.extra].into_iter().flatten() {
            socket.remove();
        }
        if let Some(real) = &self.real {
            real.stop().await;
        }
    }
}

/// Never ends, even if there is no work.
async fn forever(work: Option<impl Future<Output = ()>>) {
    match work {
        Some(work) => work.await,
        None => std::future::pending().await,
    }
}
