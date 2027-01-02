//! Lines of the Assuan protocol, which the programs of `GnuPG` speak with each
//! other.

use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, BufReader};
use zeroize::Zeroizing;

/// Longest line with its end.
const LONGEST: usize = 1002;

/// Bytes in one line of data. Three times as many are needed at most.
const PIECE: usize = 300;

/// Longest passphrase that a program may send, as in the agent of `GnuPG`.
pub const LONGEST_PASSPHRASE: usize = 255;

/// Most data that a program may send for one request.
pub const MOST_DATA: usize = 64 * 1024;

/// A reason to refuse, as `GnuPG` numbers them. The first byte says that it
/// comes from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadPassphrase = 11,
    NoSecretKey = 17,
    InvalidValue = 55,
    BadData = 79,
    NotSupported = 60,
    NoData = 58,
    Canceled = 99,
    NoAgent = 77,
    NoPinentry = 85,
    NoPassphrase = 177,
    Forbidden = 251,
    TooMuchData = 273,
}

impl Refusal {
    pub fn line(self) -> String {
        let text = match self {
            Self::BadPassphrase => "Bad passphrase",
            Self::NoSecretKey => "No secret key",
            Self::InvalidValue => "Invalid value",
            Self::BadData => "Invalid data",
            Self::NotSupported => "Not supported",
            Self::NoData => "No data",
            Self::Canceled => "Operation cancelled",
            Self::NoAgent => "No agent running",
            Self::NoPinentry => "No pinentry",
            Self::NoPassphrase => "No passphrase given",
            Self::Forbidden => "Forbidden",
            Self::TooMuchData => "Too much data for IPC layer",
        };
        format!("ERR {} {text} <Key Manager>", (4 << 24) | self as u32)
    }
}

/// Reads a line without its end. Returns `None` when there are no more.
pub async fn read_line(input: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    input
        .take(LONGEST as u64)
        .read_until(b'\n', &mut line)
        .await?;
    match line.pop() {
        None => Ok(None),
        Some(b'\n') => Ok(Some(line)),
        Some(_) => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The same for a line with a secret, of which nothing is left behind. It goes
/// past the memory of the reader, except for what is there already.
pub async fn read_secret_line(
    input: &mut BufReader<impl AsyncRead + Unpin>,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    // Growing would leave copies behind.
    let mut line = Zeroizing::new(Vec::with_capacity(LONGEST));
    loop {
        let byte = if let Some(&byte) = input.buffer().first() {
            input.consume(1);
            byte
        } else {
            match input.get_mut().read_u8().await {
                Ok(byte) => byte,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof && line.is_empty() => {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
        };
        if byte == b'\n' {
            return Ok(Some(line));
        }
        if line.len() == line.capacity() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        line.push(byte);
    }
}

/// Lines that contain the data, which can be a secret.
pub fn data_lines(data: &[u8]) -> Zeroizing<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    // Growing would leave copies behind. This is enough even if every byte has to
    // be encoded.
    let room = 3 * data.len() + 3 * data.len().div_ceil(PIECE);
    let mut lines = Zeroizing::new(Vec::with_capacity(room));
    for piece in data.chunks(PIECE) {
        lines.extend_from_slice(b"D ");
        for &byte in piece {
            if matches!(byte, b'%' | b'\r' | b'\n') {
                lines.push(b'%');
                for digit in [byte >> 4, byte & 15] {
                    lines.extend(DIGITS.get(usize::from(digit)));
                }
            } else {
                lines.push(byte);
            }
        }
        lines.push(b'\n');
    }
    lines
}

/// Undoes the encoding of one line of data.
pub fn decode(text: &[u8]) -> Vec<u8> {
    let digit = |byte: Option<&u8>| {
        let digit = char::from(*byte?).to_digit(16)?;
        u8::try_from(digit).ok()
    };
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte == b'%'
            && let (Some(high), Some(low)) = (digit(after.first()), digit(after.get(1)))
        {
            decoded.push(high << 4 | low);
            rest = after.get(2..).unwrap_or_default();
        } else {
            decoded.push(byte);
        }
    }
    decoded
}

/// Splits a line into the command in capital letters and its arguments.
pub fn split(line: &[u8]) -> (String, Vec<String>) {
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_ascii_whitespace().map(str::to_owned);
    let command = words.next().unwrap_or_default().to_ascii_uppercase();
    (command, words.collect())
}

/// Reads `NAME=VALUE`, `NAME = VALUE` or `NAME VALUE` for an option.
pub fn read_option(arguments: &[String]) -> (String, String) {
    let text = arguments.join(" ");
    let text = text.strip_prefix("--").unwrap_or(&text);
    let (name, value) = text.split_once(['=', ' ']).unwrap_or((text, ""));
    let value = value.trim_start().trim_start_matches('=').trim();
    (name.to_owned(), value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_is_read_in_each_form() {
        for text in [
            "pinentry-mode=loopback",
            "pinentry-mode loopback",
            "--pinentry-mode=loopback",
            "pinentry-mode = loopback",
        ] {
            let (_, arguments) = split(format!("OPTION {text}").as_bytes());
            let (name, value) = read_option(&arguments);
            assert_eq!((&*name, &*value), ("pinentry-mode", "loopback"), "{text}");
        }
        assert_eq!(read_option(&[]), (String::new(), String::new()));
    }

    #[test]
    fn secret_line_is_read_from_both_places() {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        runtime.unwrap().block_on(async {
            let mut input = BufReader::with_capacity(8, &b"PKSIGN\nD secret\nEND\nrest"[..]);
            assert_eq!(read_line(&mut input).await.unwrap().unwrap(), b"PKSIGN");
            for wanted in [&b"D secret"[..], b"END"] {
                let line = read_secret_line(&mut input).await.unwrap().unwrap();
                assert_eq!(*line, wanted);
            }
            assert!(read_secret_line(&mut input).await.is_err());
            let mut input = BufReader::new(&[b'a'; 5000][..]);
            assert!(read_secret_line(&mut input).await.is_err());
            let mut input = BufReader::new(&b""[..]);
            assert!(read_secret_line(&mut input).await.unwrap().is_none());
        });
    }

    #[test]
    fn data_survives_its_encoding() {
        let data: Vec<u8> = (0..=255).cycle().take(5000).collect();
        let lines = data_lines(&data);
        assert!(lines.contains(&b'%'));
        let mut decoded = Vec::new();
        for line in lines.split_inclusive(|byte| *byte == b'\n') {
            assert!(line.len() <= 1002);
            let line = line.strip_suffix(b"\n").unwrap();
            decoded.extend(decode(line.strip_prefix(b"D ").unwrap()));
        }
        assert_eq!(decoded, data);
    }

    #[test]
    fn damaged_encoding_is_taken_literally() {
        for text in ["%", "%4", "%zz", "a%"] {
            assert_eq!(decode(text.as_bytes()), text.as_bytes());
        }
        assert_eq!(decode(b"%41%0a"), b"A\n");
    }

    #[test]
    fn long_and_unfinished_lines_are_refused() {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        let read = |text: &[u8]| {
            let mut input = text;
            runtime.as_ref().unwrap().block_on(read_line(&mut input))
        };
        assert_eq!(read(b"").unwrap(), None);
        assert_eq!(read(b"RESET\nBYE").unwrap().unwrap(), b"RESET");
        assert!(read(b"RESET").is_err());
        assert!(read(&[&[b'a'; 5000][..], b"\n"].concat()).is_err());
    }
}
