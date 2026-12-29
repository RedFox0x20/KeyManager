//! Lines of the Assuan protocol, which the programs of `GnuPG` speak with each
//! other.

use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _};

/// Longest line with its end.
const LONGEST: u64 = 1002;

/// Bytes in one line of data. Three times as many are needed at most.
const PIECE: usize = 300;

/// Most data that a program may send for one request.
pub const MOST_DATA: usize = 64 * 1024;

/// A reason to refuse, as `GnuPG` numbers them. The first byte says that it
/// comes from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NoSecretKey = 17,
    BadData = 79,
    NotSupported = 60,
    NoData = 58,
    Canceled = 99,
    NoAgent = 77,
}

impl Refusal {
    pub fn line(self) -> String {
        let text = match self {
            Self::NoSecretKey => "No secret key",
            Self::BadData => "Invalid data",
            Self::NotSupported => "Not supported",
            Self::NoData => "No data",
            Self::Canceled => "Operation cancelled",
            Self::NoAgent => "No agent running",
        };
        format!("ERR {} {text} <Key Manager>", (4 << 24) | self as u32)
    }
}

/// Reads a line without its end. Returns `None` when there are no more.
pub async fn read_line(input: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    input.take(LONGEST).read_until(b'\n', &mut line).await?;
    match line.pop() {
        None => Ok(None),
        Some(b'\n') => Ok(Some(line)),
        Some(_) => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Lines that contain the data.
pub fn data_lines(data: &[u8]) -> Vec<u8> {
    let mut lines = Vec::new();
    for piece in data.chunks(PIECE) {
        lines.extend_from_slice(b"D ");
        for &byte in piece {
            if matches!(byte, b'%' | b'\r' | b'\n') {
                lines.extend_from_slice(format!("%{byte:02X}").as_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_survives_its_encoding() {
        let data: Vec<u8> = (0..=255).cycle().take(5000).collect();
        let lines = data_lines(&data);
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
