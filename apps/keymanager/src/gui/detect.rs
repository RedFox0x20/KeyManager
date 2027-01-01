//! Recognises what a file is, to offer what can be done with it.

use super::commands::Intent;
use km_files::release::MANIFEST;
use km_pgp::message::{Kind as PgpKind, detect as detect_pgp};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// How much of a file is read. The beginning tells the type.
const START: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    SshPrivateKey,
    SshPublicKey,
    SshCertificate,
    SshSignature,
    PgpKey,
    PgpMessage,
    PgpSignature,
    PgpSignedText,
    Certificate,
    CertificateRequest,
    RevocationList,
    PrivateKey,
    Pkcs12,
    Cms,
    AgeFile,
    AgeKey,
    MinisignSignature,
    MinisignKey,
    /// An answer of a time server.
    Timestamp,
    /// An encrypted backup made by this program.
    Backup,
    /// A folder or list with the signed hashes of a release.
    Release,
    Folder,
    Other,
}

impl FileKind {
    /// Completes the sentence "This is ...".
    pub const fn description(self) -> &'static str {
        match self {
            Self::SshPrivateKey => "an SSH private key",
            Self::SshPublicKey => "an SSH public key",
            Self::SshCertificate => "an SSH certificate",
            Self::SshSignature => "an SSH signature",
            Self::PgpKey => "an OpenPGP key",
            Self::PgpMessage => "an OpenPGP message",
            Self::PgpSignature => "an OpenPGP signature or revocation",
            Self::PgpSignedText => "a text with an OpenPGP signature",
            Self::Certificate => "a certificate",
            Self::CertificateRequest => "a certificate request",
            Self::RevocationList => "a list of revoked certificates",
            Self::PrivateKey => "a private key",
            Self::Pkcs12 => "a PKCS#12 file with a certificate and its key",
            Self::Cms => "a signed or encrypted S/MIME message",
            Self::AgeFile => "a file encrypted with age",
            Self::AgeKey => "an age key",
            Self::MinisignSignature => "a minisign signature",
            Self::MinisignKey => "a minisign key",
            Self::Timestamp => "a timestamp",
            Self::Backup => "an encrypted backup of keys",
            Self::Release => "a release with a list of its files",
            Self::Folder => "a folder",
            Self::Other => "a file without keys or signatures",
        }
    }

    /// What can be done with it, the most likely first.
    pub const fn intents(self) -> &'static [Intent] {
        match self {
            Self::SshPrivateKey => &[Intent::ImportSshKey, Intent::Encrypt],
            Self::SshPublicKey => &[Intent::IssueSshCertificate, Intent::ImportContactKey],
            Self::SshCertificate => &[Intent::InspectSshCertificate],
            Self::SshSignature | Self::PgpSignedText => &[Intent::Verify],
            Self::PgpKey => &[Intent::ImportPgpKey, Intent::ImportContactKey],
            Self::PgpMessage => &[Intent::Decrypt, Intent::Verify],
            Self::PgpSignature => &[Intent::Verify, Intent::ImportPgpKey],
            Self::Certificate => &[Intent::InspectCertificate, Intent::ImportCertificate],
            Self::CertificateRequest | Self::RevocationList => &[Intent::InspectCertificate],
            // SSH keys had this form in the past.
            Self::PrivateKey => &[Intent::ImportSshKey, Intent::Encrypt, Intent::EncryptForAge],
            Self::Pkcs12 => &[Intent::OpenPkcs12],
            Self::Cms => &[Intent::SmimeOpen],
            Self::AgeFile => &[Intent::DecryptAge],
            Self::AgeKey => &[Intent::ImportAgeKey, Intent::Encrypt],
            Self::MinisignSignature => &[Intent::VerifyMinisign],
            Self::MinisignKey => &[Intent::ImportMinisignKey],
            Self::Timestamp => &[Intent::Timestamp],
            Self::Backup => &[Intent::Restore, Intent::Decrypt],
            Self::Release => &[Intent::VerifyRelease, Intent::SignRelease],
            Self::Folder => &[Intent::EncryptForAge, Intent::SignRelease],
            Self::Other => &[
                Intent::Sign,
                Intent::Encrypt,
                Intent::EncryptForAge,
                Intent::SmimeCreate,
                Intent::Timestamp,
            ],
        }
    }

    /// Looks at the beginning of a file.
    pub fn of_file(path: &Path) -> io::Result<Self> {
        let about = std::fs::metadata(path)?;
        if about.is_dir() {
            let is_release = path.join(MANIFEST).is_file();
            return Ok(if is_release {
                Self::Release
            } else {
                Self::Folder
            });
        }
        if !about.is_file() {
            // Reading a pipe or device could wait forever.
            return Err(io::Error::other("this is not an ordinary file"));
        }
        let mut start = Vec::new();
        File::open(path)?.take(START).read_to_end(&mut start)?;
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        Ok(match Self::of_data(&start) {
            Self::PgpMessage if name.ends_with(".tar.pgp") => Self::Backup,
            Self::Other if name == MANIFEST => Self::Release,
            kind => kind,
        })
    }

    /// Recognises a text.
    pub fn of_text(text: &str) -> Self {
        let end = text.floor_char_boundary(64 * 1024);
        Self::of_data(&text.as_bytes()[..end])
    }

    /// Recognises a file by its first bytes.
    pub fn of_data(start: &[u8]) -> Self {
        let text = start.strip_prefix(b"\xef\xbb\xbf").unwrap_or(start);
        let kind = if text.first() == Some(&SEQUENCE) && !is_text(text) {
            of_der(text)
        } else if start.first().is_some_and(|byte| byte & 0x80 != 0) && text == start {
            of_pgp(start).filter(|_| is_pgp_packet(start))
        } else {
            of_text(&String::from_utf8_lossy(text))
        };
        kind.unwrap_or(Self::Other)
    }
}

fn is_text(data: &[u8]) -> bool {
    !data
        .iter()
        .any(|byte| byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn of_pgp(data: &[u8]) -> Option<FileKind> {
    Some(match detect_pgp(data)? {
        PgpKind::Signature => FileKind::PgpSignature,
        PgpKind::SignedText => FileKind::PgpSignedText,
        PgpKind::Message => FileKind::PgpMessage,
        PgpKind::Key => FileKind::PgpKey,
    })
}

/// Tells an OpenPGP packet from other binary files, such as pictures, that
/// start with a similar byte: the version inside the packet must exist.
fn is_pgp_packet(data: &[u8]) -> bool {
    let first = data[0];
    let (tag, header) = if first & 0x40 == 0 {
        let length_bytes = [1, 2, 4, 0][usize::from(first & 3)];
        ((first >> 2) & 0x0f, 1 + length_bytes)
    } else {
        let length_bytes = match data.get(1) {
            Some(192..=223) => 2,
            Some(255) => 5,
            _ => 1,
        };
        (first & 0x3f, 1 + length_bytes)
    };
    let Some(&version) = data.get(header) else {
        return false;
    };
    match tag {
        1 | 4 => matches!(version, 3 | 6),
        2 => matches!(version, 3 | 4 | 6),
        3 => matches!(version, 4..=6),
        5 | 6 => matches!(version, 2..=6),
        // The algorithm of compressed data.
        8 => version <= 3,
        11 => matches!(version, b'b' | b't' | b'u' | b'm'),
        18 => matches!(version, 1 | 2),
        _ => false,
    }
}

fn of_text(text: &str) -> Option<FileKind> {
    let text = text.trim_start();
    if text.starts_with("age-encryption.org/v1") {
        return Some(FileKind::AgeFile);
    }
    if text.starts_with("untrusted comment:") {
        let signature = text
            .lines()
            .any(|line| line.starts_with("trusted comment:"));
        return Some(if signature {
            FileKind::MinisignSignature
        } else {
            FileKind::MinisignKey
        });
    }
    // Before the armor, which may be part of the message.
    let lines = text.lines().take_while(|line| !line.is_empty());
    let mut head = lines.map(str::to_lowercase);
    if head.any(|line| line.contains("application/") && line.contains("pkcs7-")) {
        return Some(FileKind::Cms);
    }
    if let Some(kind) = text.lines().find_map(of_armor_header) {
        return Some(kind);
    }
    let mut lines = text.lines().map(str::trim);
    let line = lines.find(|line| !line.is_empty() && !line.starts_with('#'))?;
    if line.starts_with("AGE-SECRET-KEY-") || line.starts_with("age1") {
        return Some(FileKind::AgeKey);
    }
    let mut words = line.split_whitespace();
    let (name, data) = (words.next()?, words.next()?);
    let known = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"];
    if !known.iter().any(|start| name.starts_with(start)) || !data.starts_with("AAAA") {
        return None;
    }
    Some(if name.contains("-cert-v") {
        FileKind::SshCertificate
    } else {
        FileKind::SshPublicKey
    })
}

/// Reads a line such as `-----BEGIN CERTIFICATE-----`.
fn of_armor_header(line: &str) -> Option<FileKind> {
    let line = line.trim_end();
    if line == "---- BEGIN SSH2 PUBLIC KEY ----" {
        return Some(FileKind::SshPublicKey);
    }
    let label = line.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
    Some(match label {
        "OPENSSH PRIVATE KEY" => FileKind::SshPrivateKey,
        "SSH SIGNATURE" => FileKind::SshSignature,
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => FileKind::Certificate,
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => FileKind::CertificateRequest,
        "X509 CRL" => FileKind::RevocationList,
        "PKCS7" | "CMS" => FileKind::Cms,
        "AGE ENCRYPTED FILE" => FileKind::AgeFile,
        _ if label.starts_with("PGP ") => return of_pgp(line.as_bytes()),
        _ if label.ends_with("PRIVATE KEY") => FileKind::PrivateKey,
        _ => return None,
    })
}

const INTEGER: u8 = 0x02;
const BITS: u8 = 0x03;
const BYTES: u8 = 0x04;
const OBJECT: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// Start of the identifiers of all CMS content types: 1.2.840.113549.1.7.
const CMS_TYPES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];

/// Splits the first element from DER data: its tag, contents, and the rest.
/// Contents that end early, because only the start was read, are accepted.
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, data) = data.split_first()?;
    let (&first, data) = data.split_first()?;
    let (length, data) = match first {
        0..=0x7f => (usize::from(first), data),
        // The length follows from the contents.
        0x80 => (data.len(), data),
        0x81..=0x84 => {
            let (bytes, data) = data.split_at_checked(usize::from(first & 0x7f))?;
            let length = bytes.iter().fold(0, |sum, &b| sum << 8 | usize::from(b));
            (length, data)
        }
        _ => return None,
    };
    let (contents, rest) = data.split_at(length.min(data.len()));
    Some((tag, contents, rest))
}

/// The first elements inside of a sequence.
fn elements(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut found = Vec::new();
    while found.len() < 4
        && let Some((tag, contents, rest)) = element(data)
    {
        found.push((tag, contents));
        data = rest;
    }
    found
}

const fn is_time(tag: u8) -> bool {
    matches!(tag, 0x17 | 0x18)
}

fn is_cms(data: &[u8]) -> bool {
    matches!(elements(data)[..], [(OBJECT, id), ..] if id.starts_with(CMS_TYPES))
}

fn of_der(data: &[u8]) -> Option<FileKind> {
    let (SEQUENCE, contents, _) = element(data)? else {
        return None;
    };
    let outer = elements(contents);
    match outer.as_slice() {
        [(OBJECT, id), ..] if id.starts_with(CMS_TYPES) => Some(FileKind::Cms),
        [(INTEGER, [3]), (SEQUENCE, _), ..] => Some(FileKind::Pkcs12),
        [(INTEGER, [0 | 1]), (SEQUENCE | INTEGER | BYTES, _), ..] => Some(FileKind::PrivateKey),
        [(SEQUENCE, scheme), (BYTES, _)] if scheme.first() == Some(&OBJECT) => {
            Some(FileKind::PrivateKey)
        }
        [(SEQUENCE, status), (SEQUENCE, token), ..]
            if status.first() == Some(&INTEGER) && is_cms(token) =>
        {
            Some(FileKind::Timestamp)
        }
        [(SEQUENCE, signed), (SEQUENCE, _), ..] | [(SEQUENCE, signed)] => of_signed_part(signed),
        _ => None,
    }
}

/// Tells certificates, requests and revocation lists apart, which all have
/// the same outer form.
fn of_signed_part(data: &[u8]) -> Option<FileKind> {
    let inner = elements(data);
    let is_public_key = |data| matches!(elements(data)[..], [(SEQUENCE, _), (BITS, _), ..]);
    let is_period = |data: &[u8]| data.first().is_some_and(|&tag| is_time(tag));
    match inner.as_slice() {
        [(0xa0, _), (INTEGER, _), (SEQUENCE, _), ..] => Some(FileKind::Certificate),
        [(INTEGER, _), (SEQUENCE, _), (SEQUENCE, key), ..] if is_public_key(key) => {
            Some(FileKind::CertificateRequest)
        }
        [(INTEGER, _), _, _, (SEQUENCE, period)] if is_period(period) => {
            Some(FileKind::Certificate)
        }
        [(INTEGER, _), _, _, (tag, _)] | [(SEQUENCE, _), (SEQUENCE, _), (tag, _), ..]
            if is_time(*tag) =>
        {
            Some(FileKind::RevocationList)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_testkit::Sandbox;

    #[test]
    fn text_formats_are_recognised() {
        for (text, kind) in [
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl",
                FileKind::SshPrivateKey,
            ),
            (
                "ssh-ed25519 AAAAC3Nza me@example.org\n",
                FileKind::SshPublicKey,
            ),
            (
                "ssh-ed25519-cert-v01@openssh.com AAAAIHNza me",
                FileKind::SshCertificate,
            ),
            (
                "-----BEGIN SSH SIGNATURE-----\nU1NI",
                FileKind::SshSignature,
            ),
            ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", FileKind::PgpKey),
            (
                "Hello\r\n-----BEGIN PGP MESSAGE-----\r\n",
                FileKind::PgpMessage,
            ),
            ("-----BEGIN PGP SIGNATURE-----\n", FileKind::PgpSignature),
            (
                "-----BEGIN PGP SIGNED MESSAGE-----\n",
                FileKind::PgpSignedText,
            ),
            (
                "\u{feff}-----BEGIN CERTIFICATE-----\n",
                FileKind::Certificate,
            ),
            (
                "subject=x\n-----BEGIN CERTIFICATE-----\n",
                FileKind::Certificate,
            ),
            (
                "-----BEGIN CERTIFICATE REQUEST-----\n",
                FileKind::CertificateRequest,
            ),
            ("-----BEGIN X509 CRL-----\n", FileKind::RevocationList),
            (
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\n",
                FileKind::PrivateKey,
            ),
            ("-----BEGIN CMS-----\n", FileKind::Cms),
            (
                "MIME-Version: 1.0\nContent-Type: application/pkcs7-mime;\n\n",
                FileKind::Cms,
            ),
            ("age-encryption.org/v1\n-> X25519 abc\n", FileKind::AgeFile),
            ("-----BEGIN AGE ENCRYPTED FILE-----\n", FileKind::AgeFile),
            (
                "# created: today\nAGE-SECRET-KEY-PQ-1ABC\n",
                FileKind::AgeKey,
            ),
            (
                "untrusted comment: x\nRUQ\ntrusted comment: y\nz\n",
                FileKind::MinisignSignature,
            ),
            (
                "untrusted comment: minisign public key\nRWQ\n",
                FileKind::MinisignKey,
            ),
            (
                "Dear Sir or Madam,\n\nssh-ed25519 is nice.\n",
                FileKind::Other,
            ),
            ("0 is a number\n", FileKind::Other),
            ("", FileKind::Other),
        ] {
            assert_eq!(FileKind::of_data(text.as_bytes()), kind, "{text}");
        }
    }

    #[test]
    fn pictures_are_not_taken_for_openpgp() {
        for start in [
            &b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..],
            b"\xff\xd8\xff\xe0\0\x10JFIF",
            b"\xca\xfe\xba\xbe\0\0\0\x02",
            b"\x80",
            b"\xff\xfeH\0i\0",
        ] {
            assert_eq!(FileKind::of_data(start), FileKind::Other, "{start:?}");
        }
    }

    #[test]
    fn binary_openpgp_files_are_recognised() {
        for (start, kind) in [
            (&[0xc6, 0x2a, 6, 0, 0][..], FileKind::PgpKey),
            (&[0x99, 0x01, 0x0d, 4, 0], FileKind::PgpKey),
            (&[0xc2, 0x5e, 4, 0], FileKind::PgpSignature),
            (&[0xc1, 0xc4, 0x10, 6, 0], FileKind::PgpMessage),
            (&[0xd2, 0xff, 0, 0, 1, 0, 2, 9], FileKind::PgpMessage),
        ] {
            assert_eq!(FileKind::of_data(start), kind, "{start:?}");
        }
    }

    #[test]
    fn broken_der_is_an_ordinary_file() {
        for length in 0..40 {
            let data = vec![0x30; length];
            assert_eq!(FileKind::of_data(&data), FileKind::Other);
        }
        assert_eq!(
            FileKind::of_data(b"0\x84\xff\xff\xff\xff\x02\x01"),
            FileKind::Other
        );
    }

    #[test]
    fn every_kind_leads_to_an_action() {
        for data in ["x", "age1abc", "-----BEGIN EC PRIVATE KEY-----"] {
            let intents = FileKind::of_data(data.as_bytes()).intents();
            assert_ne!(intents, [] as [Intent; 0]);
        }
    }

    #[test]
    fn folders_and_missing_files_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(FileKind::of_file(dir.path()).unwrap(), FileKind::Folder);
        assert!(FileKind::of_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn names_tell_what_the_contents_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join(MANIFEST);
        std::fs::write(&list, "0a1b  app.tar.gz\n").unwrap();
        assert_eq!(FileKind::of_file(&list).unwrap(), FileKind::Release);
        assert_eq!(FileKind::of_file(dir.path()).unwrap(), FileKind::Release);
        let backup = dir.path().join(km_backup::archive::default_name());
        std::fs::write(&backup, "-----BEGIN PGP MESSAGE-----\n").unwrap();
        assert_eq!(FileKind::of_file(&backup).unwrap(), FileKind::Backup);
    }

    /// Lets OpenSSL make each kind of file in its binary form.
    #[test]
    fn binary_files_of_openssl_are_recognised() {
        if !km_testkit::have_tools(&["openssl"]) {
            return;
        }
        let home = Sandbox::new();
        home.write("index", "");
        home.write(
            "ca.conf",
            "[ca]\ndefault_ca=a\n[a]\ndatabase=index\ndefault_md=sha256\ndefault_crl_days=9\n\
             [tsa]\ndefault_tsa=t\n[t]\nserial=serial\nsigner_cert=t.pem\nsigner_key=k.pem\n\
             signer_digest=sha256\ndefault_policy=1.2.3\ndigests=sha256\n",
        );
        home.write("serial", "01\n");
        for command in [
            "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=a -keyout k.pem \
             -out c.pem",
            "x509 -in c.pem -outform DER -out c.der",
            "req -new -key k.pem -subj /CN=a -outform DER -out r.der",
            "ca -gencrl -config ca.conf -keyfile k.pem -cert c.pem -out l.pem",
            "crl -in l.pem -outform DER -out l.der",
            "pkcs12 -export -in c.pem -inkey k.pem -passout pass:x -out p.p12",
            "pkey -in k.pem -outform DER -out k.der",
            "pkcs8 -topk8 -in k.pem -passout pass:x -outform DER -out e.der",
            "cms -sign -signer c.pem -inkey k.pem -in c.pem -outform DER -out m.der",
            "cms -sign -signer c.pem -inkey k.pem -in c.pem -out m.eml",
            "req -x509 -key k.pem -subj /CN=t -addext extendedKeyUsage=critical,timeStamping -out \
             t.pem",
            "ts -query -data c.pem -sha256 -out t.tsq",
            "ts -reply -config ca.conf -queryfile t.tsq -out t.tsr",
        ] {
            let arguments: Vec<_> = command.split(' ').collect();
            home.run_ok("openssl", &arguments, b"");
        }
        for (name, kind) in [
            ("c.der", FileKind::Certificate),
            ("r.der", FileKind::CertificateRequest),
            ("l.der", FileKind::RevocationList),
            ("p.p12", FileKind::Pkcs12),
            ("k.der", FileKind::PrivateKey),
            ("e.der", FileKind::PrivateKey),
            ("m.der", FileKind::Cms),
            ("m.eml", FileKind::Cms),
            ("t.tsr", FileKind::Timestamp),
        ] {
            let path = home.path().join(name);
            assert_eq!(FileKind::of_file(&path).unwrap(), kind, "{name}");
        }
    }
}
