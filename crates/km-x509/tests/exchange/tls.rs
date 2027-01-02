// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]

use crate::authority::{Authority, now};
use km_testkit::have_recent_tools;
use km_x509::tls::{CheckError, Options, Report, Start, Target, check};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Stdio};

const SERVER: &str = "keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
";

/// `openssl s_server`, stopped at the end of the test.
struct Server {
    process: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    fn start(authority: &Authority, options: &str) -> Self {
        let mut process = authority
            .sandbox
            .command("openssl")
            .args("s_server -accept 127.0.0.1:0 -cert server.pem -key server.key".split(' '))
            .args(options.split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let output = BufReader::new(process.stdout.take().unwrap());
        let mut lines = output.lines().map(Result::unwrap);
        let port = lines
            .find_map(|line| {
                line.strip_prefix("ACCEPT ")?
                    .rsplit(':')
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap();
        // Keeps reading, or the server would wait for it.
        std::thread::spawn(move || lines.for_each(drop));
        Self { process, port }
    }

    fn check(&self, authority: &Authority, start: Start) -> Result<Report, CheckError> {
        look(authority, "localhost", self.port, start)
    }
}

fn look(authority: &Authority, host: &str, port: u16, start: Start) -> Result<Report, CheckError> {
    let mut target: Target = format!("{host}:{port}").parse().unwrap();
    target.start = start;
    let trusted = authority.trusted();
    let options = Options {
        trusted: &trusted,
        system: false,
        warn_days: 14,
        now: now(),
    };
    check(&target, &options)
}

fn authority() -> Authority {
    let authority = Authority::new();
    authority.issue("server", "P-256", SERVER);
    authority
}

#[test]
fn good_servers_have_no_problems_and_their_encryption_is_described() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    for (options, protocol, group, is_post_quantum) in [
        ("", "TLS 1.3", "X25519MLKEM768", true),
        ("-groups P-256", "TLS 1.3", "secp256r1", false),
        (
            "-groups SecP384r1MLKEM1024",
            "TLS 1.3",
            "secp384r1MLKEM1024",
            true,
        ),
        ("-tls1_2 -groups X25519", "TLS 1.2", "X25519", false),
    ] {
        let server = Server::start(&authority, options);
        let report = server.check(&authority, Start::Direct).unwrap();
        assert_eq!(report.problems, Vec::<String>::new(), "{options}");
        assert!(report.is_trusted);
        assert_eq!(report.protocol, protocol);
        assert_eq!(report.key_exchange.to_lowercase(), group.to_lowercase());
        assert_eq!(
            report.strength.is_quantum_safe(),
            is_post_quantum,
            "{options}"
        );
        assert_eq!(report.notes.is_empty(), is_post_quantum, "{options}");
        assert_eq!(report.chain, [authority.certificate("server")]);
        assert!((29..=30).contains(&report.days_left));
    }
}

#[test]
fn servers_with_post_quantum_certificates_are_understood() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    authority.issue("server", "ML-DSA-65", SERVER);
    let server = Server::start(&authority, "");
    let report = server.check(&authority, Start::Direct).unwrap();
    assert_eq!(report.problems, Vec::<String>::new());
    assert!(report.chain[0].algorithm.contains("ML-DSA"));
}

#[test]
fn bad_certificates_are_shown_with_what_is_wrong() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let expect = |issuer: &str, extensions: &str, validity: &str, words: &str| {
        authority.certify("server", issuer, extensions, validity);
        let server = Server::start(&authority, "");
        let report = server.check(&authority, Start::Direct).unwrap();
        assert_eq!(report.chain, [authority.certificate("server")]);
        assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
        assert!(report.problems[0].contains(words), "{:?}", report.problems);
        report.is_trusted
    };
    let past = "-not_before 20200101000000Z -not_after 20210101000000Z";
    assert!(!expect("root", SERVER, past, "expired"));
    assert!(expect("root", SERVER, "-days 5", "expires in"));
    let other = SERVER.replace("localhost", "other.example");
    assert!(!expect("root", &other, "-days 30", "is for other.example"));
    authority.make_root("stranger");
    assert!(!expect("stranger", SERVER, "-days 30", "not trusted"));
    let mail = SERVER.replace("serverAuth", "emailProtection");
    assert!(!expect("root", &mail, "-days 30", "must not be used"));
}

#[test]
fn mail_servers_are_asked_to_start_the_encryption() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    for (start, name) in [(Start::Smtp, "smtp"), (Start::Imap, "imap")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The server of OpenSSL cannot do this, so this one talks first.
        let server = Server::start(&authority, "");
        let inner = server.port;
        let mail_server = std::thread::spawn(move || introduce(&listener, start, inner));
        let report = look(&authority, "localhost", port, start).unwrap();
        assert!(report.is_trusted, "{name}: {:?}", report.problems);
        mail_server.join().unwrap();
    }
}

/// Speaks as a mail server and then passes everything on.
fn introduce(listener: &TcpListener, start: Start, port: u16) {
    let (mut client, _) = listener.accept().unwrap();
    let mut reader = BufReader::with_capacity(1, client.try_clone().unwrap());
    let mut expect = |word: &str| {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains(word), "{line}");
    };
    if start == Start::Smtp {
        client
            .write_all(b"220-mail.example\r\n220 ready\r\n")
            .unwrap();
        expect("EHLO");
        client
            .write_all(b"250-mail.example\r\n250 STARTTLS\r\n")
            .unwrap();
        expect("STARTTLS");
        client.write_all(b"220 go ahead\r\n").unwrap();
    } else {
        client.write_all(b"* OK ready\r\n").unwrap();
        expect("STARTTLS");
        client
            .write_all(b"* CAPABILITY IMAP4rev1\r\na1 OK begin\r\n")
            .unwrap();
    }
    let mut server = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (mut from_client, mut to_server) =
        (client.try_clone().unwrap(), server.try_clone().unwrap());
    let upwards = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_server);
        let _ = to_server.shutdown(std::net::Shutdown::Both);
    });
    let _ = std::io::copy(&mut server, &mut client);
    upwards.join().unwrap();
}

#[test]
fn servers_without_encryption_give_a_clear_answer() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let answer = |start: Start, text: &'static [u8]| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(text);
            // Until the client has read it and goes away.
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        });
        let error = look(&authority, "127.0.0.1", port, start).unwrap_err();
        server.join().unwrap();
        error
    };
    let error = answer(Start::Direct, b"HTTP/1.1 400 Bad Request\r\n\r\n");
    assert!(error.to_string().contains("does not speak TLS"), "{error}");
    let refusal = b"220 hello\r\n250 only this\r\n502 no such command\r\n";
    let error = answer(Start::Smtp, refusal);
    assert!(matches!(error, CheckError::NoStartTls { .. }), "{error}");
    let error = answer(Start::Imap, b"* OK\r\na1 BAD what\r\n");
    assert!(matches!(error, CheckError::NoStartTls { .. }), "{error}");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let error = look(&authority, "127.0.0.1", port, Start::Direct).unwrap_err();
    assert!(matches!(error, CheckError::Connect { .. }), "{error}");
}
