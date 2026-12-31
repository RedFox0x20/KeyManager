//! Requests to web servers. Only made when the user asked for them and knows
//! the name of the server, so a redirect to another server is not followed.

use std::time::Duration;
use ureq::Body;
use ureq::http::{Response, Uri, header::LOCATION};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

const TIMEOUT: Duration = Duration::from_secs(30);
const REDIRECTS: usize = 3;

/// A request failed.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The server has no such document.
    #[error("{0} was not found")]
    NotFound(String),
    /// The server points to one that the user was not told about.
    #[error("{url} redirects to another server, {target}; it was not contacted")]
    OtherServer {
        /// The address.
        url: String,
        /// Where the redirect leads.
        target: String,
    },
    /// Nobody could be contacted at such an address.
    #[error("cannot load {url}: {reason}")]
    Unusable {
        /// The address.
        url: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The server cannot be reached, or gave no usable answer.
    #[error("cannot load {url}: {reason}")]
    Failed {
        /// The address.
        url: String,
        /// What went wrong.
        reason: String,
    },
}

/// Whether to insist on an encrypted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Only HTTPS.
    Encrypted,
    /// Also plain HTTP, for answers that prove by a signature that they are
    /// genuine, and for tests on this computer.
    Any,
}

fn agent(transport: Transport) -> ureq::Agent {
    agent_trusting(transport, RootCerts::PlatformVerifier)
}

fn agent_trusting(transport: Transport, roots: RootCerts) -> ureq::Agent {
    let tls = TlsConfig::builder().root_certs(roots);
    ureq::Agent::config_builder()
        .https_only(transport == Transport::Encrypted)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .user_agent("keymanager")
        .tls_config(tls.build())
        .build()
        .into()
}

fn failed(url: &str, error: &ureq::Error) -> HttpError {
    match error {
        ureq::Error::StatusCode(404) => HttpError::NotFound(url.to_owned()),
        ureq::Error::BadUri(_) | ureq::Error::Http(_) | ureq::Error::RequireHttpsOnly(_) => {
            HttpError::Unusable {
                url: url.to_owned(),
                reason: error.to_string(),
            }
        }
        error => HttpError::Failed {
            url: url.to_owned(),
            reason: error.to_string(),
        },
    }
}

/// Address that a redirect leads to, if it stays on the same server.
fn redirect(url: &str, answer: &Response<Body>) -> Result<String, HttpError> {
    let unusable = || HttpError::Failed {
        url: url.to_owned(),
        reason: "the server sent an unusable redirect".to_owned(),
    };
    let target = answer.headers().get(LOCATION).ok_or_else(unusable)?;
    let target = target.to_str().map_err(|_| unusable())?;
    let here: Uri = url.parse().map_err(|_| unusable())?;
    let (scheme, server) = (here.scheme_str(), here.authority().ok_or_else(unusable)?);
    if target.starts_with('/') && !target.starts_with("//") {
        return Ok(format!("{}://{server}{target}", scheme.unwrap_or("https")));
    }
    let there: Uri = target.parse().map_err(|_| unusable())?;
    if there.scheme_str() == scheme && there.authority() == Some(server) {
        return Ok(target.to_owned());
    }
    Err(HttpError::OtherServer {
        url: url.to_owned(),
        target: target.to_owned(),
    })
}

/// Loads a document of at most `limit` bytes. Redirects are followed only
/// within the same server.
///
/// # Errors
/// Fails when the server cannot be reached, refuses, or sends too much.
pub fn get(url: &str, transport: Transport, limit: u64) -> Result<Vec<u8>, HttpError> {
    load(&agent(transport), url, limit)
}

/// Loads a document over HTTPS from a private server, whose certificate leads to
/// the root certificate `root` (PEM).
///
/// # Errors
/// Fails when the root is unreadable, the server cannot be reached, refuses, or
/// sends too much.
pub fn get_with_root(url: &str, root: &str, limit: u64) -> Result<Vec<u8>, HttpError> {
    let root = Certificate::from_pem(root.as_bytes()).map_err(|error| failed(url, &error))?;
    let agent = agent_trusting(Transport::Encrypted, RootCerts::from([root]));
    load(&agent, url, limit)
}

fn load(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, HttpError> {
    let mut address = url.to_owned();
    for _ in 0..=REDIRECTS {
        let mut answer = agent
            .get(&address)
            .call()
            .map_err(|error| failed(&address, &error))?;
        if answer.status().is_redirection() {
            address = redirect(&address, &answer)?;
            continue;
        }
        return read(&address, &mut answer, limit);
    }
    Err(HttpError::Failed {
        url: url.to_owned(),
        reason: "too many redirects".to_owned(),
    })
}

fn read(url: &str, answer: &mut Response<Body>, limit: u64) -> Result<Vec<u8>, HttpError> {
    let body = answer.body_mut().with_config().limit(limit);
    body.read_to_vec().map_err(|error| failed(url, &error))
}

/// Sends a document and loads the answer of at most `limit` bytes. Redirects
/// are not followed.
///
/// # Errors
/// Fails when the server cannot be reached, refuses, or sends too much.
pub fn post(
    url: &str,
    content_type: &str,
    body: &[u8],
    transport: Transport,
    limit: u64,
) -> Result<Vec<u8>, HttpError> {
    let mut answer = agent(transport)
        .post(url)
        .content_type(content_type)
        .send(body)
        .map_err(|error| failed(url, &error))?;
    if answer.status().is_redirection() {
        return Err(HttpError::Failed {
            url: url.to_owned(),
            reason: "the server redirects to another address".to_owned(),
        });
    }
    read(url, &mut answer, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Answers each request with a redirect to `target`, except for `/end`.
    fn server(target: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let target = target.to_owned();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let lines: Vec<_> = BufReader::new(&stream)
                    .lines()
                    .map_while(Result::ok)
                    .take_while(|line| !line.is_empty())
                    .collect();
                let answer = if lines[0].starts_with("GET /end") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
                        .to_owned()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        address
    }

    #[test]
    fn redirects_stay_on_the_server_that_was_named() {
        let load = |target: &str| get(&format!("{}/start", server(target)), Transport::Any, 100);
        assert_eq!(load("/end").unwrap(), b"done");
        let elsewhere = format!("{}/end", server("/end"));
        for target in [
            elsewhere.as_str(),
            "//127.0.0.2/end",
            "https://127.0.0.1/end",
        ] {
            assert!(
                matches!(load(target), Err(HttpError::OtherServer { .. })),
                "{target}"
            );
        }
        assert!(matches!(load("/start"), Err(HttpError::Failed { .. })));
    }

    #[test]
    fn plain_http_is_refused_unless_allowed() {
        let address = format!("{}/end", server("/end"));
        assert!(get(&address, Transport::Encrypted, 100).is_err());
        assert!(get(&address, Transport::Any, 3).is_err());
    }
}
