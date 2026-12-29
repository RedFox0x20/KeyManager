//! Messages of the SSH agent protocol as bytes.
//!
//! What other agents hold is passed on without being understood, so keys of
//! kinds that we do not know work too.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const ADD_IDENTITY: u8 = 17;
pub const REMOVE_IDENTITY: u8 = 18;
pub const REMOVE_ALL_IDENTITIES: u8 = 19;
pub const ADD_SMARTCARD_KEY: u8 = 20;
pub const REMOVE_SMARTCARD_KEY: u8 = 21;
pub const ADD_ID_CONSTRAINED: u8 = 25;
pub const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const EXTENSION: u8 = 27;

/// Longest message. Far more than OpenSSH allows, because our own programs
/// send whole files to be signed.
const LONGEST: usize = 256 * 1024 * 1024;

/// A public key or certificate, as the protocol names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub blob: Vec<u8>,
    pub comment: Vec<u8>,
}

/// Splits off a string as SSH encodes it: its length, then its bytes.
pub fn string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = data.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (string, rest) = rest.split_at_checked(length)?;
    *data = rest;
    Some(string)
}

fn length(number: usize) -> io::Result<[u8; 4]> {
    u32::try_from(number)
        .map(u32::to_be_bytes)
        .map_err(io::Error::other)
}

/// Adds a string as SSH encodes it.
pub fn put(message: &mut Vec<u8>, string: &[u8]) -> io::Result<()> {
    message.extend(length(string.len())?);
    message.extend(string);
    Ok(())
}

/// Reads one message. Returns `None` when the other side has finished.
pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let length = match stream.read_u32().await {
        Ok(length) => u64::from(length),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    };
    if length == 0 || length > LONGEST as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Grows with what arrives, not with what is announced.
    let mut message = Vec::new();
    stream.take(length).read_to_end(&mut message).await?;
    if message.len() as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(message))
}

pub async fn write(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let mut packet = Vec::with_capacity(4 + message.len());
    packet.extend(length(message.len())?);
    packet.extend(message);
    stream.write_all(&packet).await?;
    stream.flush().await
}

pub fn encode_identities(identities: &[Identity]) -> io::Result<Vec<u8>> {
    let mut message = vec![IDENTITIES_ANSWER];
    message.extend(length(identities.len())?);
    for part in identities.iter().flat_map(|i| [&i.blob, &i.comment]) {
        put(&mut message, part)?;
    }
    Ok(message)
}

/// Returns `None` for any other or a damaged message.
pub fn decode_identities(message: &[u8]) -> Option<Vec<Identity>> {
    let (count, mut rest) = message
        .strip_prefix(&[IDENTITIES_ANSWER])?
        .split_first_chunk::<4>()?;
    // Not collected with a known size, which the other side could make up.
    let mut identities = Vec::new();
    for _ in 0..u32::from_be_bytes(*count) {
        identities.push(Identity {
            blob: string(&mut rest)?.to_vec(),
            comment: string(&mut rest)?.to_vec(),
        });
    }
    Some(identities)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Identity> {
        [("key", "me"), ("", "")]
            .map(|(blob, comment)| Identity {
                blob: blob.into(),
                comment: comment.into(),
            })
            .to_vec()
    }

    #[test]
    fn identities_are_read_as_they_were_written() {
        let message = encode_identities(&sample()).unwrap();
        assert_eq!(decode_identities(&message), Some(sample()));
    }

    #[test]
    fn incomplete_identities_are_refused() {
        let message = encode_identities(&sample()).unwrap();
        for length in 0..message.len() {
            assert_eq!(decode_identities(&message[..length]), None, "{length}");
        }
    }
}
