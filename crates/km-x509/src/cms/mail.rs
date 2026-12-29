//! Messages in the form of mail, as S/MIME defines them.

use super::{CmsError, Kind, decode_lines, decode_pem, encode_lines, kind};
use std::time::{SystemTime, UNIX_EPOCH};

/// Longest line that mail servers pass on.
const LONGEST: usize = 998;

/// How a message is written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Binary, for files with names such as `letter.p7s` or `letter.p7m`.
    Der,
    /// Text with a line at the top and bottom that says what it is.
    Pem,
    /// The body of a mail with its headers.
    Mail,
}

/// A message as it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The message in DER format.
    pub message: Vec<u8>,
    /// What was signed, for a mail that keeps it readable.
    pub content: Option<Vec<u8>>,
    /// The form it came in.
    pub format: Format,
    /// Addresses of the sender, if this is a mail that names one. Nobody checked
    /// them. An address that cannot be read is an empty text.
    pub sender: Option<Vec<String>>,
}

/// The headers and the body of a mail or of a part.
struct Part<'a> {
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

impl<'a> Part<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut rest = data;
        loop {
            let end = rest.iter().position(|&byte| byte == b'\n');
            let (line, next) = match end {
                Some(end) => (&rest[..end], &rest[end + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
            // Other programs could see two headers there.
            if line.contains('\r') {
                return None;
            }
            if line.is_empty() {
                let body = next;
                return (!headers.is_empty()).then_some(Self { headers, body });
            }
            if line.starts_with([' ', '\t']) {
                // A long header continues.
                let (_, value) = headers.last_mut()?;
                value.push(' ');
                value.push_str(line.trim());
            } else {
                let (name, value) = line.split_once(':')?;
                if name.is_empty() || name.contains(|c: char| !c.is_ascii_graphic()) {
                    return None;
                }
                headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
            end?;
            rest = next;
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(own, _)| own == name);
        found.map(|(_, value)| value.as_str())
    }

    /// The kind of contents in lower case, without its parameters.
    fn content_type(&self) -> String {
        let value = self.header("content-type").unwrap_or("text/plain");
        let kind = value.split(';').next().unwrap_or_default();
        kind.trim().to_ascii_lowercase()
    }

    fn parameter(&self, wanted: &str) -> Option<String> {
        let mut rest = self.header("content-type")?.split_once(';')?.1;
        loop {
            let (name, value) = rest.split_once('=')?;
            let value = value.trim_start();
            let (value, next) = match value.strip_prefix('"') {
                Some(quoted) => {
                    let (value, next) = quoted.split_once('"')?;
                    (value, next.split_once(';').map(|(_, next)| next))
                }
                None => match value.split_once(';') {
                    Some((value, next)) => (value.trim(), Some(next)),
                    None => (value.trim(), None),
                },
            };
            if name.trim().eq_ignore_ascii_case(wanted) {
                return Some(value.to_owned());
            }
            rest = next?;
        }
    }

    /// The body without its transfer encoding.
    fn decoded(&self) -> Option<Vec<u8>> {
        let encoding = self.header("content-transfer-encoding").unwrap_or("7bit");
        match encoding.to_ascii_lowercase().as_str() {
            "7bit" | "8bit" | "binary" => Some(self.body.to_vec()),
            "base64" => decode_lines(self.body),
            "quoted-printable" => decode_quoted(self.body),
            _ => None,
        }
    }
}

fn decode_quoted(body: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some((&byte, next)) = rest.split_first() {
        rest = next;
        if byte != b'=' {
            output.push(byte);
        } else if let Some(next) = rest
            .strip_prefix(b"\r\n")
            .or_else(|| rest.strip_prefix(b"\n"))
        {
            rest = next;
        } else {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            let &[high, low, ..] = rest else { return None };
            output.push(u8::try_from(digit(high)? * 16 + digit(low)?).ok()?);
            rest = &rest[2..];
        }
    }
    Some(output)
}

/// Ends every line the way mail does.
fn with_mail_line_ends(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len() + data.len() / 40);
    let mut last = 0;
    for &byte in data {
        if byte == b'\n' && last != b'\r' {
            output.push(b'\r');
        }
        output.push(byte);
        last = byte;
    }
    output
}

/// Ends every line the way files on Unix do.
fn with_file_line_ends(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len());
    let mut rest = data.iter().copied().peekable();
    while let Some(byte) = rest.next() {
        if byte != b'\r' || rest.peek() != Some(&b'\n') {
            output.push(byte);
        }
    }
    output
}

/// Whether text passes through all mail servers without a change.
fn is_simple_text(data: &[u8]) -> bool {
    data.split(|&byte| byte == b'\n').all(|line| {
        line.len() <= LONGEST
            && line
                .iter()
                .all(|byte| *byte == b'\t' || (b' '..=b'~').contains(byte))
            && !line.ends_with(b" ")
            && !line.ends_with(b"\t")
            && !line.starts_with(b"From ")
    })
}

/// Makes a part of a mail out of a file. This is what gets signed or
/// encrypted.
#[must_use]
pub fn part(data: &[u8]) -> Vec<u8> {
    if is_simple_text(data) {
        let mut output = b"Content-Type: text/plain; charset=utf-8\r\n\r\n".to_vec();
        output.extend(with_mail_line_ends(data));
        return output;
    }
    let is_text = std::str::from_utf8(data).is_ok() && !data.contains(&0);
    let kind = if is_text {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let body = encode_lines(data, "\r\n");
    format!("Content-Type: {kind}\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}").into_bytes()
}

/// Takes the file out of a part of a mail. `None` if it is no such part, or
/// has parts of its own.
#[must_use]
pub fn contents(part: &[u8]) -> Option<Vec<u8>> {
    let part = Part::parse(part)?;
    part.header("content-type")?;
    let kind = part.content_type();
    if kind.starts_with("multipart/") || kind.starts_with("message/") {
        return None;
    }
    let data = part.decoded()?;
    let encoding = part.header("content-transfer-encoding");
    let is_encoded = encoding.is_some_and(|e| e.eq_ignore_ascii_case("base64"));
    if kind.starts_with("text/") && !is_encoded {
        return Some(with_file_line_ends(&data));
    }
    Some(data)
}

/// Writes a mail whose contents are inside of the message, so that they can be
/// read only with software for S/MIME.
///
/// # Errors
/// Fails when this is no message in DER format, or a damaged one.
pub fn write(message: &[u8]) -> Result<String, CmsError> {
    let smime_type = match kind(message).ok_or(CmsError::Unreadable)? {
        Kind::Signed => "signed-data",
        Kind::Encrypted if super::Envelope::read(message)?.is_authenticated() => {
            "authEnveloped-data"
        }
        Kind::Encrypted => "enveloped-data",
    };
    Ok(format!(
        "MIME-Version: 1.0\nContent-Disposition: attachment; filename=\"smime.p7m\"\n\
         Content-Type: application/pkcs7-mime; smime-type={smime_type}; name=\"smime.p7m\"\n\
         Content-Transfer-Encoding: base64\n\n{}",
        encode_lines(message, "\n")
    ))
}

/// Writes a mail with a readable part and the signature over it. `hash` is
/// the function that the signature uses, see [`super::Signer::mail_hash`].
#[must_use]
pub fn write_signed(part: &[u8], signature: &[u8], hash: &str) -> Vec<u8> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = time.map_or(0, |time| time.as_nanos());
    // Must not appear in the part. Both numbers make that impossible.
    let boundary = format!("----{time:X}{:032X}", rand::random::<u128>());
    let mut output = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/signed; \
         protocol=\"application/pkcs7-signature\"; micalg=\"{hash}\"; \
         boundary=\"{boundary}\"\r\n\r\nThis is a signed message in the format of S/MIME.\r\n\
         \r\n--{boundary}\r\n"
    )
    .into_bytes();
    output.extend_from_slice(part);
    output.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\n\
             Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n{}\
             \r\n--{boundary}--\r\n",
            encode_lines(signature, "\r\n")
        )
        .as_bytes(),
    );
    output
}

fn find(data: &[u8], wanted: &[u8]) -> Option<usize> {
    data.windows(wanted.len()).position(|part| part == wanted)
}

/// Splits a mail with a readable part and its signature.
fn split_signed(mail: &Part<'_>) -> Option<(Vec<u8>, Vec<u8>)> {
    let boundary = format!("--{}", mail.parameter("boundary")?);
    // The signature is over the part with these line ends.
    let mut body = b"\r\n".to_vec();
    body.extend(with_mail_line_ends(mail.body));
    let line = format!("\r\n{boundary}\r\n").into_bytes();
    let start = find(&body, &line)? + line.len();
    let rest = &body[start..];
    let end = find(rest, &line)?;
    let signature = &rest[end + line.len()..];
    let signature = &signature[..find(signature, format!("\r\n{boundary}").as_bytes())?];
    let signature = Part::parse(signature)?;
    signature
        .content_type()
        .ends_with("pkcs7-signature")
        .then(|| Some((rest[..end].to_vec(), signature.decoded()?)))?
}

/// Removes comments and quoted texts from a header, which can contain
/// anything that looks like an address. The second result is whether they all
/// have an end.
fn without_comments(header: &str) -> (String, bool) {
    let mut output = String::new();
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut rest = header.chars();
    while let Some(c) = rest.next() {
        match c {
            '\\' if quoted || depth > 0 => {
                rest.next();
            }
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            c if !quoted && depth == 0 => output.push(c),
            _ => {}
        }
    }
    (output, !quoted && depth == 0)
}

/// The addresses in a header such as `From`. One that cannot be read is an
/// empty text, so that nobody overlooks it.
fn addresses(header: &str) -> Vec<String> {
    let (plain, is_complete) = without_comments(header);
    let read = |entry: &str| {
        let address = match entry.split_once('<') {
            Some((_, rest)) => rest.strip_suffix('>').unwrap_or_default(),
            None => entry,
        };
        let address = address.trim();
        let is_usable = address.matches('@').count() == 1
            && !address
                .contains(|c: char| c.is_whitespace() || c.is_control() || "<>:".contains(c));
        if is_usable { address } else { "" }.to_owned()
    };
    let mut found: Vec<_> = plain
        .split([',', ';'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(read)
        .collect();
    if !is_complete {
        // Other programs could see an address in the rest.
        found.push(String::new());
    }
    found
}

/// Everyone who sent a mail, according to all its headers for that.
fn sender(mail: &Part<'_>) -> Option<Vec<String>> {
    let mut headers = mail
        .headers
        .iter()
        .filter(|(name, _)| name == "from")
        .map(|(_, value)| addresses(value))
        .peekable();
    headers.peek()?;
    let mut found = Vec::new();
    for mut addresses in headers {
        if addresses.is_empty() {
            addresses.push(String::new());
        }
        found.append(&mut addresses);
    }
    Some(found)
}

/// Finds the message in a file: binary, as text, or as a mail.
///
/// # Errors
/// Fails when there is none.
pub fn read(data: &[u8]) -> Result<Found, CmsError> {
    if data.first() == Some(&0x30) {
        return Ok(Found {
            message: data.to_vec(),
            content: None,
            format: Format::Der,
            sender: None,
        });
    }
    if let Some(message) = decode_pem(data, &["CMS", "PKCS7", "SIGNED MESSAGE"]) {
        // A mail can quote a message, but then something comes before it.
        if data.trim_ascii_start().starts_with(b"-----BEGIN ") {
            return Ok(Found {
                message,
                content: None,
                format: Format::Pem,
                sender: None,
            });
        }
    }
    let mail = Part::parse(data).ok_or(CmsError::Unreadable)?;
    let (message, content) = match mail.content_type().as_str() {
        "multipart/signed" => {
            let (content, signature) = split_signed(&mail).ok_or(CmsError::Unreadable)?;
            (signature, Some(content))
        }
        "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
            (mail.decoded().ok_or(CmsError::Unreadable)?, None)
        }
        _ => return Err(CmsError::Unreadable),
    };
    Ok(Found {
        message,
        content,
        format: Format::Mail,
        sender: sender(&mail),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn senders_are_read_without_being_fooled() {
        let one = |header: &str| addresses(header);
        assert_eq!(one("alice@example.org"), ["alice@example.org"]);
        assert_eq!(one("Alice <alice@example.org>"), ["alice@example.org"]);
        assert_eq!(
            one("\"bob@example.org, <eve@x.org>\" (carol@x.org \\) <d@x.org>) <alice@example.org>"),
            ["alice@example.org"]
        );
        assert_eq!(one("a@x.org, B <b@x.org>"), ["a@x.org", "b@x.org"]);
        for odd in [
            "Alice",
            "a@x.org <",
            "<a@x.org> b@x.org",
            "a@b@x.org",
            "a@x.org b@x.org",
            "(a@x.org",
        ] {
            assert_eq!(one(odd), [""], "{odd}");
        }
        assert_eq!(one("a@x.org \""), ["a@x.org", ""]);
        assert_eq!(one("a@x.org, \"B <b@x.org>"), ["a@x.org", ""]);
        assert_eq!(one("a@x.org (, b@x.org"), ["a@x.org", ""]);
        // Some programs start a new line there.
        assert!(Part::parse(b"Subject: x\rFrom: a@x.org\r\n\r\n").is_none());
        let mail = b"From: a@x.org\r\nSubject: x\r\nfrom: b@x.org\r\nFrom:\r\n\r\n";
        let mail = Part::parse(mail).unwrap();
        assert_eq!(sender(&mail).unwrap(), ["a@x.org", "b@x.org", ""]);
        assert_eq!(sender(&Part::parse(b"Subject: x\r\n\r\n").unwrap()), None);
    }

    #[test]
    fn files_survive_becoming_a_part_of_a_mail() {
        for data in [
            &b"one\ntwo\n"[..],
            b"no line end",
            b"",
            b"carriage\r\nreturn\r\n",
            "Gr\u{fc}\u{df}e\n".as_bytes(),
            b"trailing space \n",
            b"From here\n",
            &[0, 255, 13, 10, 10],
            &[b'x'; 2000],
        ] {
            let part = part(data);
            assert!(part.is_ascii());
            assert_eq!(contents(&part).unwrap(), data);
        }
    }

    #[test]
    fn signed_mail_is_split_even_with_other_line_ends() {
        let content = part(b"one\n\n--two\n");
        let mail = write_signed(&content, &[0x30, 0], "sha-512");
        for mail in [mail.clone(), with_file_line_ends(&mail)] {
            let found = read(&mail).unwrap();
            assert_eq!(found.message, [0x30, 0]);
            assert_eq!(found.content.as_deref(), Some(&content[..]));
        }
    }

    #[test]
    fn parameters_and_long_headers_are_understood() {
        let text = b"Subject: x\r\nContent-Type: Multipart/Signed;\r\n\tmicalg=sha-256; Boundary=\"a;=b\"\r\n\r\n";
        let part = Part::parse(text).unwrap();
        assert_eq!(part.content_type(), "multipart/signed");
        assert_eq!(part.parameter("boundary").unwrap(), "a;=b");
        assert_eq!(part.parameter("micalg").unwrap(), "sha-256");
        assert_eq!(part.parameter("other"), None);
    }

    #[test]
    fn quoted_text_is_decoded() {
        let part = b"Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nGr=C3=BC=\n=C3=9Fe=3D";
        assert_eq!(contents(part).unwrap(), "Gr\u{fc}\u{df}e=".as_bytes());
        assert!(decode_quoted(b"=4").is_none());
        assert!(decode_quoted(b"=+4").is_none());
    }

    #[test]
    fn other_text_is_no_message() {
        for text in [&b""[..], b"hello", b"Subject: x\n\nhello", b"\n\n", b"a: b"] {
            assert!(read(text).is_err());
        }
    }
}
