//! Puts the answers where the authority looks for them, and removes them again.

use super::{AcmeError, DnsRecord, Method, Observer};
use crate::text::one_line;
use km_platform::command::{Launch, Logged as _};
use km_platform::fs::{Access, Existing, Staged};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const PLACE: &str = "/.well-known/acme-challenge/";
/// Longer requests do not come from an authority.
const REQUEST_LIMIT: usize = 8 * 1024;
const REQUEST_TIME: Duration = Duration::from_secs(10);
/// Some programs wait until all name servers know a record.
const HOOK_TIME: Duration = Duration::from_mins(10);
/// How much of the messages of a program is kept.
const HOOK_MESSAGES: usize = 4 * 1024;

/// What the authority wants to see for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Answer {
    token: String,
    text: String,
    record: DnsRecord,
}

impl Answer {
    pub(super) fn new(
        name: &str,
        token: &str,
        text: &str,
        value: String,
    ) -> Result<Self, AcmeError> {
        // It becomes the name of a file, so the server must not choose freely.
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if token.is_empty() || token.len() > 200 || !token.bytes().all(plain) {
            return Err(AcmeError::Server(
                "the authority sent an invalid token".to_owned(),
            ));
        }
        let domain = name.strip_prefix("*.").unwrap_or(name);
        Ok(Self {
            token: token.to_owned(),
            text: text.to_owned(),
            record: DnsRecord {
                name: format!("_acme-challenge.{domain}"),
                value,
            },
        })
    }
}

/// Everything that has to be removed again.
#[derive(Default)]
pub(super) struct Published {
    listeners: Vec<JoinHandle<()>>,
    files: Vec<PathBuf>,
    records: Vec<DnsRecord>,
    hook: Vec<String>,
}

impl Published {
    pub(super) async fn publish(
        &mut self,
        method: &Method,
        answers: &[Answer],
        observer: &mut dyn Observer,
    ) -> Result<(), AcmeError> {
        match method {
            Method::Listen { port, address } => self.listen(*port, *address, answers).await,
            Method::Webroot { directory } => self.write_files(directory, answers),
            Method::DnsManual => {
                let records: Vec<_> = answers.iter().map(|a| a.record.clone()).collect();
                if !observer.add_records(&records) {
                    return Err(AcmeError::Cancelled);
                }
                self.records = records;
                Ok(())
            }
            Method::DnsHook { command, wait } => {
                self.hook.clone_from(command);
                for answer in answers {
                    // Remembered first, since a hook can fail halfway.
                    self.records.push(answer.record.clone());
                    run_hook(command, "add", &answer.record, HOOK_TIME)?;
                }
                if *wait > 0 {
                    observer.note(&format!("Waiting {wait} seconds for the DNS records."));
                    tokio::time::sleep(Duration::from_secs(*wait)).await;
                }
                Ok(())
            }
        }
    }

    async fn listen(
        &mut self,
        port: u16,
        address: Option<IpAddr>,
        answers: &[Answer],
    ) -> Result<(), AcmeError> {
        let texts = answers.iter().map(|a| (a.token.clone(), a.text.clone()));
        let texts: Arc<HashMap<_, _>> = Arc::new(texts.collect());
        let everywhere = [Ipv6Addr::UNSPECIFIED.into(), Ipv4Addr::UNSPECIFIED.into()];
        let addresses = address.map_or(everywhere.to_vec(), |address| vec![address]);
        let mut failure = None;
        for address in addresses {
            match TcpListener::bind((address, port)).await {
                Ok(listener) => {
                    self.listeners
                        .push(tokio::spawn(serve(listener, Arc::clone(&texts))));
                }
                // Often the first one serves both kinds of addresses.
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        match failure {
            Some(error) if self.listeners.is_empty() => Err(AcmeError::Publish(format!(
                "cannot listen on port {port}: {error}. Use the directory of the web server that \
                 runs there, or forward port 80 to another port and choose that one"
            ))),
            _ => Ok(()),
        }
    }

    fn write_files(&mut self, directory: &Path, answers: &[Answer]) -> Result<(), AcmeError> {
        let place = directory.join(PLACE.trim_matches('/'));
        let access = |source| AcmeError::Io {
            path: place.clone(),
            source,
        };
        std::fs::create_dir_all(&place).map_err(access)?;
        for answer in answers {
            let path = place.join(&answer.token);
            let mut file = Staged::new(&path, Existing::Replace, Access::Default)?;
            file.write_all(answer.text.as_bytes()).map_err(access)?;
            file.commit()?;
            self.files.push(path);
        }
        Ok(())
    }

    /// Removes everything. Problems are only mentioned, since they do not change
    /// the result of the order.
    pub(super) fn withdraw(self, observer: &mut dyn Observer) {
        for listener in &self.listeners {
            listener.abort();
        }
        for file in &self.files {
            if let Err(error) = std::fs::remove_file(file) {
                observer.note(&format!("Cannot remove {}: {error}", file.display()));
            }
        }
        if self.hook.is_empty() && !self.records.is_empty() {
            observer.note("You can remove the DNS records again.");
            return;
        }
        let mut is_stuck = false;
        for record in &self.records {
            let start = Instant::now();
            let result = if is_stuck {
                Err(AcmeError::Hook("it does not end".to_owned()))
            } else {
                run_hook(&self.hook, "remove", record, HOOK_TIME)
            };
            // Waiting again for each of the others would take hours.
            is_stuck |= start.elapsed() >= HOOK_TIME;
            if let Err(error) = result {
                observer.note(&format!(
                    "Cannot remove the record {}: {error}",
                    record.name
                ));
            }
        }
    }
}

/// Adds the arguments of a program that changes the DNS. Only the user knows what those
/// from the settings are, so they stay out of the log. The others will be public anyway.
fn prepare_hook<'a>(
    command: &'a mut Command,
    arguments: &[String],
    action: &str,
    record: &DnsRecord,
) -> Launch<'a> {
    command
        .args(arguments)
        .args([action, &record.name, &record.value])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .logged()
        .hide(0..arguments.len())
}

/// Runs `PROGRAM ARGUMENTS add|remove NAME VALUE`. The value can start with `-`. A
/// program that takes longer than `limit` is stopped.
fn run_hook(
    command: &[String],
    action: &str,
    record: &DnsRecord,
    limit: Duration,
) -> Result<(), AcmeError> {
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| AcmeError::Hook("there is no program".to_owned()))?;
    let failed = |error: io::Error| AcmeError::Hook(format!("cannot start {program}: {error}"));
    let mut command = Command::new(program);
    let mut child = prepare_hook(&mut command, arguments, action, record)
        .spawn()
        .map_err(failed)?;
    let (sender, messages) = mpsc::channel();
    if let Some(stream) = child.stderr.take() {
        std::thread::spawn(move || sender.send(read_end(stream)));
    }
    let end = Instant::now() + limit;
    let status: ExitStatus = loop {
        if let Some(status) = child.try_wait().map_err(failed)? {
            break status;
        }
        if Instant::now() >= end {
            // Fails only if it ended by itself just now.
            let _ = child.kill();
            let _ = child.wait();
            return Err(AcmeError::Hook(format!(
                "{program} did not end within {} seconds and was stopped",
                limit.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if status.success() {
        return Ok(());
    }
    // Something that it started may keep the stream open.
    let text = messages.recv_timeout(Duration::from_secs(1));
    let text = text.unwrap_or_default();
    let last = one_line(text.trim_end().lines().last().unwrap_or_default());
    Err(AcmeError::Hook(format!(
        "{program} ended with {status}: {last}"
    )))
}

/// Reads everything, so that the program can go on, and returns the end of it.
fn read_end(mut stream: impl Read) -> String {
    let mut end = Vec::new();
    let mut part = [0; HOOK_MESSAGES];
    while let Ok(length @ 1..) = stream.read(&mut part) {
        end.extend_from_slice(&part[..length]);
        end.drain(..end.len().saturating_sub(HOOK_MESSAGES));
    }
    String::from_utf8_lossy(&end).into_owned()
}

async fn serve(listener: TcpListener, texts: Arc<HashMap<String, String>>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let texts = Arc::clone(&texts);
                tokio::spawn(async move {
                    // Whoever asks is gone or too slow then, and can ask again.
                    let _ = tokio::time::timeout(REQUEST_TIME, answer(stream, &texts)).await;
                });
            }
            // For example too many open files, which ends by itself.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Answers one request and closes the connection.
async fn answer(stream: TcpStream, texts: &HashMap<String, String>) -> io::Result<()> {
    let mut request = Vec::new();
    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
        let mut part = [0; 1024];
        stream.readable().await?;
        match stream.try_read(&mut part) {
            Ok(0) => return Ok(()),
            Ok(length) => request.extend_from_slice(&part[..length]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if request.len() > REQUEST_LIMIT {
            return Ok(());
        }
    }
    let response = respond(&request, texts);
    let mut rest = response.as_bytes();
    while !rest.is_empty() {
        stream.writable().await?;
        match stream.try_write(rest) {
            Ok(length) => rest = &rest[length..],
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn respond(request: &[u8], texts: &HashMap<String, String>) -> String {
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut words = line.split(|b| *b == b' ');
    let is_get = words.next() == Some(b"GET");
    let path = words.next().and_then(|path| std::str::from_utf8(path).ok());
    let token = path.and_then(|path| path.strip_prefix(PLACE));
    let text = token.filter(|_| is_get).and_then(|token| texts.get(token));
    let (status, text) = text.map_or(("404 Not Found", ""), |text| ("200 OK", text.as_str()));
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: \
         {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(token: &str) -> Result<Answer, AcmeError> {
        Answer::new("*.example.org", token, "text", "value".to_owned())
    }

    #[test]
    fn token_cannot_leave_the_directory() {
        for token in ["", "../x", "a/b", "a.b", "a\\b", "a b"] {
            assert!(answer(token).is_err(), "{token}");
        }
    }

    #[test]
    fn record_of_a_wildcard_belongs_to_its_parent() {
        assert_eq!(
            answer("abc").unwrap().record.name,
            "_acme-challenge.example.org"
        );
    }

    #[test]
    fn listener_answers_only_known_tokens() {
        let texts = HashMap::from([("abc".to_owned(), "abc.key".to_owned())]);
        let ask = |request: &str| respond(request.as_bytes(), &texts);
        let known = ask("GET /.well-known/acme-challenge/abc HTTP/1.1\r\n\r\n");
        assert!(known.starts_with("HTTP/1.1 200") && known.ends_with("\r\n\r\nabc.key"));
        for request in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET /.well-known/acme-challenge/abcd HTTP/1.1\r\n\r\n",
            "POST /.well-known/acme-challenge/abc HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert!(ask(request).starts_with("HTTP/1.1 404"), "{request}");
        }
    }

    struct Notes(Vec<String>);

    impl Observer for Notes {
        fn note(&mut self, text: &str) {
            self.0.push(text.to_owned());
        }
        fn add_records(&mut self, _: &[DnsRecord]) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn files_in_the_web_directory_disappear_again() {
        let dir = tempfile::tempdir().unwrap();
        let method = Method::Webroot {
            directory: dir.path().to_owned(),
        };
        let mut published = Published::default();
        let mut notes = Notes(Vec::new());
        let answers = [answer("abc").unwrap()];
        published
            .publish(&method, &answers, &mut notes)
            .await
            .unwrap();
        let file = dir.path().join(".well-known/acme-challenge/abc");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "text");
        published.withdraw(&mut notes);
        assert!(!file.exists());
        assert_eq!(notes.0, [] as [String; 0]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failing_hook_stops_the_order_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let script = format!("echo \"$@\" >> '{}'; test \"$1\" = remove", log.display());
        let command = ["sh", "-c", &script, "hook"].map(str::to_owned).to_vec();
        let method = Method::DnsHook { command, wait: 0 };
        let mut published = Published::default();
        let mut notes = Notes(Vec::new());
        let answers = [answer("abc").unwrap()];
        let result = published.publish(&method, &answers, &mut notes).await;
        assert!(matches!(result, Err(AcmeError::Hook(_))));
        published.withdraw(&mut notes);
        let log = std::fs::read_to_string(log).unwrap();
        let expected = "add _acme-challenge.example.org value\n\
                        remove _acme-challenge.example.org value\n";
        assert_eq!(log, expected);
    }

    #[test]
    fn what_the_user_configured_for_a_hook_stays_out_of_the_log() {
        let record = answer("abc").unwrap().record;
        let arguments = ["--key", "s3cret"].map(str::to_owned);
        let mut command = Command::new("hook");
        let shown = prepare_hook(&mut command, &arguments, "add", &record).line();
        assert_eq!(
            shown,
            "hook [hidden] [hidden] add _acme-challenge.example.org value"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_hook_has_limited_time_and_its_messages_are_harmless() {
        let run = |script: &str, limit| {
            let command = ["sh", "-c", script].map(str::to_owned);
            let record = answer("abc").unwrap().record;
            let start = Instant::now();
            let result = run_hook(&command, "add", &record, limit);
            // Far less than what the scripts sleep.
            assert!(start.elapsed() < Duration::from_secs(20), "{script}");
            result.map_err(|error| error.to_string())
        };
        let (short, long) = (Duration::from_millis(200), Duration::from_secs(15));
        let error = run("exec sleep 60", short).unwrap_err();
        assert!(error.contains("did not end"), "{error}");
        // What it leaves behind may keep running, and keeps its streams.
        assert_eq!(run("sleep 30 & exit 0", long), Ok(()));
        // More than fits into a pipe.
        let chatty =
            "head -c 300000 /dev/zero | tr '\\0' x >&2; printf '\\nno \\033[2J zone\\n' >&2";
        let error = run(&format!("{chatty}; exit 1"), long).unwrap_err();
        assert!(error.ends_with("no \u{fffd}[2J zone"), "{error}");
    }

    #[tokio::test]
    async fn busy_port_is_explained() {
        let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let method = Method::Listen {
            port: busy.local_addr().unwrap().port(),
            address: Some(Ipv4Addr::LOCALHOST.into()),
        };
        let mut published = Published::default();
        let result = published
            .publish(&method, &[], &mut Notes(Vec::new()))
            .await;
        assert!(result.unwrap_err().to_string().contains("forward port 80"));
    }
}
