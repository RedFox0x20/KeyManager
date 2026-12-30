use crate::authority::{Authority, SIGNING, TIMESTAMP, now};
use km_testkit::have_recent_tools;
use km_x509::cms::Verdict;
use km_x509::timestamp::{Hash, Request, TimestampError, fetch, verify};
use km_x509::trust::Trusted;
use km_x509::weak::Weak;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

const DATA: &[u8] = b"a contract\n";
const CONFIG: &str = "[tsa]
default_tsa = own
[own]
serial = serial
signer_cert = tsa.pem
signer_key = tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha512
ess_cert_id_alg = sha256
";

fn authority() -> Authority {
    let authority = Authority::new();
    authority.issue("tsa", "P-256", TIMESTAMP);
    authority.sandbox.write("config", CONFIG);
    authority.sandbox.write("serial", "01\n");
    authority.sandbox.write("data", DATA);
    authority
}

fn answer(authority: &Authority, request: &[u8]) -> Vec<u8> {
    authority.sandbox.write("request", request);
    authority.openssl("ts -reply -config config -queryfile request -out answer");
    authority.read("answer")
}

/// Answers a single request of a client over HTTP.
fn serve(authority: &Authority, listener: &TcpListener, change: impl Fn(Vec<u8>) -> Vec<u8>) {
    let (mut stream, _) = listener.accept().unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end().to_ascii_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        if line.is_empty() {
            break;
        }
    }
    let mut request = vec![0; length];
    reader.read_exact(&mut request).unwrap();
    let body = answer(authority, &change(request));
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
}

/// Asks a server that treats the request with `change`.
fn ask(
    authority: &Authority,
    request: &Request,
    change: impl Fn(Vec<u8>) -> Vec<u8>,
) -> Result<Vec<u8>, TimestampError> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/tsr", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let client = scope.spawn(move || fetch(&address, request));
        serve(authority, &listener, change);
        client.join().unwrap()
    })
}

#[test]
fn timestamps_from_a_server_prove_the_time_of_the_file() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let trusted = authority.trusted();
    for hash in [Hash::Sha256, Hash::Sha512] {
        let request = Request::new(DATA, hash).unwrap();
        let answer = ask(&authority, &request, |request| request).unwrap();
        let result = verify(&answer, DATA, Some(&request), &trusted, now(), Weak::NONE).unwrap();
        assert_eq!(result.verdict, Verdict::Trusted);
        assert!(now().abs_diff(result.time) < 60);
        assert_eq!(result.policy, "1.2.3.4.1");
        assert_eq!(result.certificate.unwrap().name, "tsa");

        authority
            .sandbox
            .write("ours.tsq", request.to_der().unwrap());
        authority.sandbox.write("ours.tsr", &answer);
        authority.openssl("ts -verify -queryfile ours.tsq -in ours.tsr -CAfile root.pem");

        let other = verify(
            &answer,
            b"another contract\n",
            None,
            &trusted,
            now(),
            Weak::NONE,
        )
        .unwrap();
        assert!(matches!(other.verdict, Verdict::Invalid(_)));
        let unknown = verify(&answer, DATA, None, &Trusted::default(), now(), Weak::NONE).unwrap();
        assert_eq!(unknown.verdict, Verdict::UnknownSigner);
    }
}

#[test]
fn timestamps_without_an_answer_around_them_are_read() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    authority.openssl("ts -query -data data -sha256 -cert -out request");
    let request = authority.read("request");
    answer(&authority, &request);
    let token = authority.openssl("ts -reply -in answer -token_out");
    let request = Request::read(&request).unwrap();
    let trusted = authority.trusted();
    let result = verify(&token, DATA, Some(&request), &trusted, now(), Weak::NONE).unwrap();
    assert_eq!(result.verdict, Verdict::Trusted);
}

#[test]
fn answers_to_other_requests_are_refused() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let request = Request::new(DATA, Hash::Sha256).unwrap();
    for data in [DATA, b"another file".as_slice()] {
        let other = Request::new(data, Hash::Sha256).unwrap().to_der().unwrap();
        let result = ask(&authority, &request, |_| other.clone());
        assert!(
            matches!(result, Err(TimestampError::Mismatch(_))),
            "{result:?}"
        );
    }
    let refused = ask(&authority, &request, |_| b"nonsense".to_vec());
    assert!(
        matches!(refused, Err(TimestampError::Refused(_))),
        "{refused:?}"
    );
}

#[test]
fn certificates_for_other_uses_cannot_make_timestamps() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let request = Request::new(DATA, Hash::Sha256).unwrap();
    let good = answer(&authority, &request.to_der().unwrap());
    let trusted = authority.trusted();
    for position in [good.len() - 1, good.len() / 2, 100] {
        let mut bad = good.clone();
        bad[position] ^= 1;
        let result = verify(&bad, DATA, Some(&request), &trusted, now(), Weak::NONE);
        let is_trusted = result.is_ok_and(|result| result.verdict == Verdict::Trusted);
        assert!(!is_trusted, "byte {position}");
    }
    // An ordinary signature about the same contents, which `openssl ts` itself
    // refuses to make.
    authority.certify("tsa", "root", SIGNING, "-days 30");
    let info = authority.openssl("ts -reply -in answer -token_out");
    authority.sandbox.write("token", info);
    authority.openssl("cms -verify -noverify -inform DER -in token -binary -out info");
    let forged = authority.openssl(
        "cms -sign -cades -binary -nodetach -econtent_type 1.2.840.113549.1.9.16.1.4 -in info \
         -signer tsa.pem -inkey tsa.key -md sha256 -outform DER",
    );
    let result = verify(&forged, DATA, None, &trusted, now(), Weak::NONE).unwrap();
    assert!(matches!(result.verdict, Verdict::Invalid(_)), "{result:?}");
}

#[test]
fn an_authority_above_a_time_server_needs_no_special_purpose() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let issuer = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";
    authority.issue("middle", "P-256", issuer);
    authority.certify("tsa", "middle", TIMESTAMP, "-days 30");
    let config = CONFIG.replace("signer_key", "certs = middle.pem\nsigner_key");
    authority.sandbox.write("config", config);
    let request = Request::new(DATA, Hash::Sha256).unwrap();
    let good = answer(&authority, &request.to_der().unwrap());
    authority.openssl("ts -verify -data data -in answer -CAfile root.pem -untrusted middle.pem");
    let result = verify(
        &good,
        DATA,
        Some(&request),
        &authority.trusted(),
        now(),
        Weak::NONE,
    )
    .unwrap();
    assert_eq!(result.verdict, Verdict::Trusted);

    // One that is limited to something else still cannot vouch for it.
    let limited = format!("{issuer}extendedKeyUsage=emailProtection\n");
    authority.certify("middle", "root", &limited, "-days 60");
    let bad = answer(&authority, &request.to_der().unwrap());
    let result = verify(
        &bad,
        DATA,
        Some(&request),
        &authority.trusted(),
        now(),
        Weak::NONE,
    )
    .unwrap();
    assert_ne!(result.verdict, Verdict::Trusted);
}

#[test]
fn a_time_before_the_certificate_of_the_server_proves_nothing() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let validity = "-not_before 20400101000000Z -not_after 20410101000000Z";
    authority.certify("tsa", "root", TIMESTAMP, validity);
    let request = Request::new(DATA, Hash::Sha256).unwrap();
    let early = answer(&authority, &request.to_der().unwrap());
    // In the middle of 2040.
    let later = 2_224_000_000;
    let result = verify(
        &early,
        DATA,
        Some(&request),
        &authority.trusted(),
        later,
        Weak::NONE,
    )
    .unwrap();
    assert!(matches!(result.verdict, Verdict::Invalid(_)), "{result:?}");
}

#[test]
fn weak_timestamps_count_only_if_the_user_accepts_all_reasons() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = authority();
    let trusted = authority.trusted();
    let short = "RSA -pkeyopt rsa_keygen_bits:1024";
    for (algorithm, digest, file, expected) in [
        ("P-384", "sha1", "sha256", Weak::SHA1),
        (short, "sha256", "sha256", Weak::SHORT_RSA),
        (short, "sha1", "sha256", Weak::BOTH),
        // Only the hash of the file is weak here.
        (short, "sha256", "sha1", Weak::BOTH),
    ] {
        authority.issue("tsa", algorithm, TIMESTAMP);
        let config = CONFIG.replace("digests = ", "digests = sha1, ");
        authority.sandbox.write("config", config);
        authority.openssl(&format!("ts -query -data data -{file} -cert -out request"));
        // OpenSSL 4 ignores `signer_digest` in the configuration.
        authority.openssl(&format!(
            "ts -reply -config config -queryfile request -out answer -{digest}"
        ));
        let answer = authority.read("answer");
        for accepted in [Weak::NONE, Weak::SHA1, Weak::SHORT_RSA, Weak::BOTH] {
            let check = |data: &[u8]| verify(&answer, data, None, &trusted, now(), accepted);
            let result = check(DATA).unwrap();
            let label = format!("{algorithm} {digest} {file} {accepted:?}: {result:?}");
            if expected.without(accepted).is_none() {
                assert_eq!(result.verdict, Verdict::Trusted, "{label}");
                assert!(!result.outdated.is_empty(), "{label}");
            } else {
                assert!(matches!(result.verdict, Verdict::Invalid(_)), "{label}");
                assert_eq!(result.needs, expected, "{label}");
            }
            let other = check(b"another contract\n").unwrap();
            assert!(matches!(other.verdict, Verdict::Invalid(_)));
            assert_eq!(other.needs, Weak::NONE);
        }
    }
}
