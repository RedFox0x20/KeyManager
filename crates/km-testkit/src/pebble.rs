//! A local ACME server that hands out certificates for tests.

use crate::Sandbox;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Different free ports of this computer. Another program could take one, which
/// is unlikely in the short time until it is used.
fn free_ports<const N: usize>() -> [u16; N] {
    // All are held until the last one is known, or one could appear twice.
    let listeners: [_; N] =
        std::array::from_fn(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    listeners.map(|listener| listener.local_addr().unwrap().port())
}

/// Pebble, with a DNS server that sends every name to this computer. Both end
/// when this is dropped.
pub struct Pebble {
    children: Vec<Child>,
    port: u16,
    dns_control: u16,
    /// Where it looks for the answers to HTTP-01.
    pub http_port: u16,
}

impl Pebble {
    /// Starts both servers. The certificate and the key, both PEM, are for the
    /// address 127.0.0.1.
    ///
    /// # Panics
    /// Panics when a server does not start.
    #[must_use]
    pub fn start(sandbox: &Sandbox, certificate: &str, key: &str) -> Self {
        // One at a time. Another test that looks for free ports holds them for a moment,
        // and could be mistaken for our server.
        static STARTING: Mutex<()> = Mutex::new(());
        let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
        sandbox.write("pebble.pem", certificate);
        sandbox.write("pebble.key", key);
        let [port, management, dns, dns_control, http_port, tls_port] = free_ports();
        let config = format!(
            r#"{{"pebble": {{"listenAddress": "127.0.0.1:{port}",
                "managementListenAddress": "127.0.0.1:{management}",
                "certificate": "pebble.pem", "privateKey": "pebble.key",
                "httpPort": {http_port}, "tlsPort": {tls_port},
                "ocspResponderURL": "", "externalAccountBindingRequired": false}}}}"#
        );
        sandbox.write("pebble.json", config);
        let mut children = Vec::new();
        let mut start = |program: &str, arguments: &[&str]| {
            let child = sandbox
                .command(program)
                .args(arguments)
                .env_remove("PEBBLE_VA_ALWAYS_VALID")
                .env("PEBBLE_VA_NOSLEEP", "1")
                // Every order has to prove its names again.
                .env("PEBBLE_AUTHZREUSE", "0")
                // By default it refuses some requests at random.
                .env("PEBBLE_WFE_NONCEREJECT", "0")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            children.push(child.unwrap());
        };
        let (dns, control) = (
            format!("127.0.0.1:{dns}"),
            format!("127.0.0.1:{dns_control}"),
        );
        let arguments = [
            "-dnsserver",
            &dns,
            "-management",
            &control,
            "-defaultIPv6",
            "",
            "-http01",
            "",
            "-https01",
            "",
            "-tlsalpn01",
            "",
            "-doh",
            "",
        ];
        start("pebble-challtestsrv", &arguments);
        start("pebble", &["-config", "pebble.json", "-dnsserver", &dns]);
        let pebble = Self {
            children,
            port,
            dns_control,
            http_port,
        };
        pebble.wait();
        pebble
    }

    fn wait(&self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        for port in [self.port, self.dns_control] {
            while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
                assert!(Instant::now() < deadline, "no server at port {port}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// Address of its directory.
    #[must_use]
    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}/dir", self.port)
    }

    /// Port of the ACME server.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Port that accepts changes of the DNS records.
    #[must_use]
    pub fn dns_control(&self) -> u16 {
        self.dns_control
    }

    /// Adds a TXT record.
    ///
    /// # Panics
    /// Panics when the DNS server refuses.
    pub fn add_record(&self, name: &str, value: &str) {
        let body = format!(r#"{{"host": "{name}.", "value": "{value}"}}"#);
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.dns_control)).unwrap();
        let request = format!(
            "POST /set-txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: \
             {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
}

impl Drop for Pebble {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
