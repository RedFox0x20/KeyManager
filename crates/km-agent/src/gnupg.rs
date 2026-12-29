//! Takes the place of the agent of `GnuPG`.
//!
//! Our own keys are used here, under the same rules as for SSH. Everything else
//! goes to the real agent, which runs behind this one on a socket of its own.

use crate::access::{Origin, Shared};
use crate::assuan::{MOST_DATA, Refusal, data_lines, decode, read_line, split};
use crate::destination::Bindings;
use crate::keys::Secret;
use crate::policy::Purpose;
use crate::server::{Peer, ServeError, peer};
use crate::sexp::{Sexp, list};
use crate::socket::Socket;
use km_pgp::raw::{Encrypted, Numbers, Part};
use km_pgp::remote::RawSignature;
use km_platform::tools::background_command;
use std::collections::HashSet;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// Time for the real agent to start and to greet.
const PATIENCE: Duration = Duration::from_secs(10);
/// Wait before the next connection after one failed.
const BREAK: Duration = Duration::from_millis(200);

/// Hands the sockets over. The program expects them behind the usual three, and
/// checks that they are meant for this process.
const START: &str = r#"
exec 3<&0 4<&1 </dev/null >/dev/null 2>&1
export LISTEN_PID=$$ LISTEN_FDS=2 LISTEN_FDNAMES=std:extra
exec "$0" --supervised
"#;

/// Where to stand in for the agent of `GnuPG`.
#[derive(Debug)]
pub struct Setup {
    /// Where `gpg` looks for its agent.
    pub socket: PathBuf,
    /// The socket for other computers, which can only sign and decrypt.
    pub extra: Option<PathBuf>,
    /// These two sockets, if a service manager has opened them already.
    pub passed: [Option<std::os::unix::net::UnixListener>; 2],
    /// A directory of ours for the sockets of the real agent.
    pub directory: PathBuf,
    /// The real `gpg-agent`.
    pub program: PathBuf,
    /// Where it keeps its keys, or `None` for the usual place.
    pub home: Option<PathBuf>,
}

/// The real agent. It is started when it is needed.
struct Real {
    setup: Setup,
    process: tokio::sync::Mutex<Option<Child>>,
}

impl Real {
    fn socket(&self, extra: bool) -> PathBuf {
        let name = if extra { "S.extra" } else { "S.gpg-agent" };
        self.setup.directory.join(name)
    }

    fn start(&self) -> io::Result<Child> {
        km_platform::fs::create_private_dir(&self.setup.directory)?;
        let listen = |extra| -> io::Result<Stdio> {
            let socket = self.socket(extra);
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
            .stdin(listen(false)?)
            .stdout(listen(true)?)
            .stderr(Stdio::null())
            .spawn()
    }

    /// Connects, and returns the greeting too.
    async fn connect(&self, extra: bool) -> io::Result<(Vec<u8>, Upstream)> {
        let mut process = self.process.lock().await;
        // One from an earlier run of ours may still be there.
        let stream = match UnixStream::connect(self.socket(extra)).await {
            Ok(stream) => stream,
            Err(_) => {
                if let Some(mut old) = process.take() {
                    // It has ended or does not listen any more.
                    let _ = old.kill();
                    let _ = old.wait();
                }
                *process = Some(self.start()?);
                UnixStream::connect(self.socket(extra)).await?
            }
        };
        drop(process);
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
        if let Ok(mut stream) = UnixStream::connect(self.socket(false)).await {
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
        _ => return None,
    };
    Some(list("sig-val", [signature]))
}

fn read_encrypted(data: &[u8]) -> Option<Encrypted> {
    let data = Sexp::parse(data)?;
    if !data.is_named("enc-val") {
        return None;
    }
    if let Some(number) = data.find("rsa").and_then(|rsa| rsa.find("a")?.value()) {
        let zeros = number.iter().take_while(|byte| **byte == 0).count();
        return Some(Encrypted::Rsa(number.get(zeros..)?.to_vec()));
    }
    let point = data.find("ecdh")?.find("e")?.value()?;
    Some(Encrypted::Ecdh(if point.len() == 32 {
        [&[0x40], point].concat()
    } else {
        point.to_vec()
    }))
}

impl Client {
    async fn say(&mut self, line: &[u8]) -> io::Result<()> {
        self.output.write_all(&[line, b"\n"].concat()).await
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
    /// gone, so that no question for it stays open.
    async fn hear(&mut self) -> io::Result<Vec<u8>> {
        let gone = || io::Error::from(io::ErrorKind::UnexpectedEof);
        let upstream = self.upstream.as_mut().ok_or_else(gone)?;
        let mut line = std::pin::pin!(read_line(&mut upstream.input));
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
        upstream.output.write_all(&[line, b"\n"].concat()).await
    }

    /// Lets the real agent do it. Returns its last line, which is not passed on,
    /// and the lines before if `keep` is set.
    async fn ask_real(&mut self, line: &[u8], keep: bool) -> io::Result<Vec<Vec<u8>>> {
        self.tell(line).await?;
        let mut kept = Vec::new();
        loop {
            let answer = self.hear().await?;
            if answer.starts_with(b"INQUIRE ") {
                self.say(&answer).await?;
                loop {
                    let gone = io::ErrorKind::UnexpectedEof;
                    let line = read_line(&mut self.input).await?.ok_or(gone)?;
                    self.tell(&line).await?;
                    if matches!(&line[..], b"END" | b"CAN") {
                        break;
                    }
                }
                continue;
            }
            let ends = answer == b"OK" || answer.starts_with(b"OK ") || answer.starts_with(b"ERR ");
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
        let state = self.shared.state();
        let keys = state.keys.iter().filter(|_| state.locked.is_none());
        keys.filter(|key| key.secret.is_some() || can_ask)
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

    /// Asks the user if necessary, like for SSH.
    async fn authorize(&self, purpose: Purpose, data: &[u8]) -> Result<(Secret, Part), String> {
        let chosen = self.chosen.as_ref().ok_or("no key was chosen")?;
        let from = Origin {
            program: self.program.clone(),
            bindings: &Bindings::default(),
            data,
            remote: self.extra,
        };
        let secret = self.shared.authorize(&chosen.id, purpose, from).await?;
        Ok((secret, chosen.part.clone()))
    }

    async fn sign(&mut self) -> io::Result<()> {
        let Some((hash, digest)) = self.digest.clone() else {
            return self.refuse(Refusal::NoData).await;
        };
        let Ok((secret, part)) = self.authorize(Purpose::OpenPgp, &digest).await else {
            return self.refuse(Refusal::Canceled).await;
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
            Ok(Some(signature)) => self.give(&signature.write()).await,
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

    async fn decrypt(&mut self, arguments: &[String]) -> io::Result<()> {
        if arguments.iter().any(|argument| argument.starts_with("--")) {
            return self.refuse(Refusal::NotSupported).await;
        }
        let Some(data) = self.inquire().await? else {
            return self.refuse(Refusal::Canceled).await;
        };
        let Some(encrypted) = read_encrypted(&data) else {
            return self.refuse(Refusal::BadData).await;
        };
        let secret = self.authorize(Purpose::OpenPgpDecrypt, &data).await;
        let Ok((secret, part)) = secret else {
            return self.refuse(Refusal::Canceled).await;
        };
        let is_rsa = matches!(encrypted, Encrypted::Rsa(_));
        let work = move || match &secret {
            Secret::Pgp(key) => key.raw.decrypt(&part.fingerprint, &encrypted).ok(),
            Secret::Card(key) => key.decrypt(&part.fingerprint, &encrypted).ok(),
            _ => None,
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
            "RESET" | "OPTION" | "NOP" if self.upstream.is_none() => {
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

    fn reset(&mut self, command: &str) {
        if command == "RESET" {
            self.chosen = None;
            self.digest = None;
        }
    }

    async fn serve(mut self, greeting: Option<Vec<u8>>) -> io::Result<()> {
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
    /// With whether other computers may be at the other end.
    listeners: Vec<(Socket, bool)>,
    real: Arc<Real>,
}

impl Service {
    /// Opens the sockets.
    ///
    /// # Errors
    /// Fails when the real agent has them.
    pub async fn open(mut setup: Setup) -> Result<Self, ServeError> {
        let mut listeners = Vec::new();
        let [passed, passed_extra] = std::mem::take(&mut setup.passed);
        for (path, passed, extra) in [
            (Some(&setup.socket), passed, false),
            (setup.extra.as_ref(), passed_extra, true),
        ] {
            let Some(path) = path else { continue };
            match Socket::open(path, passed).await {
                Ok(socket) => listeners.push((socket, extra)),
                Err(error) => {
                    remove(&listeners);
                    return Err(error);
                }
            }
        }
        let process = tokio::sync::Mutex::default();
        Ok(Self {
            listeners,
            real: Arc::new(Real { setup, process }),
        })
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

    /// Serves programs. Never ends.
    pub async fn serve(&self, shared: &Arc<Shared>) {
        let listeners = self.listeners.iter();
        let mut waiting =
            listeners.map(|(socket, extra)| Self::accept(socket, *extra, shared, &self.real));
        match (waiting.next(), waiting.next()) {
            (Some(first), Some(second)) => {
                tokio::join!(first, second);
            }
            (Some(only), None) => only.await,
            _ => std::future::pending().await,
        }
    }

    pub async fn close(&self) {
        remove(&self.listeners);
        self.real.stop().await;
    }
}

fn remove(listeners: &[(Socket, bool)]) {
    for (socket, _) in listeners {
        socket.remove();
    }
}
