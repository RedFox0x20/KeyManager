//! Messages of the SSH agent protocol as bytes.
//!
//! What other agents hold is passed on without being understood, so keys of
//! kinds that we do not know work too.

use std::io::{self, Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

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
pub const LOCK: u8 = 22;
pub const UNLOCK: u8 = 23;
pub const ADD_ID_CONSTRAINED: u8 = 25;
pub const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const EXTENSION: u8 = 27;
pub const EXTENSION_RESPONSE: u8 = 29;

/// Longest message. Far more than OpenSSH allows, because our own programs
/// send whole files to be signed.
pub const LONGEST: usize = 256 * 1024 * 1024;

/// Longest message of the programs of OpenSSH, enough for everybody else.
pub const LONGEST_OPENSSH: usize = 256 * 1024;

/// Room that every message gets at once. Those with keys and passphrases are shorter,
/// so they never move, which would leave a copy behind.
const ROOM: u64 = 64 * 1024;
/// The methods that read want to have some room left even at the end.
const SPARE: usize = 64;

/// A message, or a part of one. It may contain secrets, and is erased at its end.
pub type Message = Zeroizing<Vec<u8>>;

/// Adds bytes to a message, without leaving a copy behind if it has to move.
pub fn add(message: &mut Message, bytes: &[u8]) {
    let length = message.len() + bytes.len();
    if length > message.capacity() {
        let room = length.max(2 * message.capacity()).max(SPARE);
        let mut larger = Zeroizing::new(Vec::with_capacity(room));
        larger.extend_from_slice(message);
        // Erases the smaller one.
        *message = larger;
    }
    message.extend_from_slice(bytes);
}

/// Lets other code write into a message.
pub struct Writer<'a>(pub &'a mut Message);

impl Write for Writer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        add(self.0, bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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

/// An empty message with room for this length. A longer one grows with what
/// arrives, not with what is announced.
fn empty(length: u64, longest: usize) -> io::Result<Message> {
    if length == 0 || length > longest as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let room = usize::try_from(length.min(ROOM)).map_err(io::Error::other)?;
    Ok(Zeroizing::new(Vec::with_capacity(room + SPARE)))
}

fn complete(message: Message, length: u64) -> io::Result<Message> {
    if message.len() as u64 == length {
        Ok(message)
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Puts the length in front of a message.
fn packet(message: &[u8]) -> io::Result<Message> {
    let mut packet = Zeroizing::new(Vec::with_capacity(4 + message.len()));
    packet.extend(length(message.len())?);
    packet.extend(message);
    Ok(packet)
}

/// Reads one message that is not longer than this. Returns `None` when the other side
/// has finished.
pub async fn read(
    stream: &mut (impl AsyncRead + Unpin),
    longest: usize,
) -> io::Result<Option<Message>> {
    let length = match stream.read_u32().await {
        Ok(length) => u64::from(length),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut message = empty(length, longest)?;
    stream.take(length).read_to_end(&mut message).await?;
    complete(message, length).map(Some)
}

pub async fn write(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    stream.write_all(&packet(message)?).await?;
    stream.flush().await
}

/// Sends a message and waits for the answer.
pub fn exchange(stream: &mut (impl Read + Write), message: &[u8]) -> io::Result<Message> {
    stream.write_all(&packet(message)?)?;
    stream.flush()?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u64::from(u32::from_be_bytes(length));
    let mut answer = empty(length, LONGEST)?;
    stream.take(length).read_to_end(&mut answer)?;
    complete(answer, length)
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

    /// Gives one byte after the other, like a slow program.
    struct Slow(io::Cursor<Vec<u8>>);

    impl Read for Slow {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let end = buffer.len().min(1);
            Read::read(&mut self.0, &mut buffer[..end])
        }
    }

    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn message_with_a_secret_does_not_move_while_it_is_read() {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        let runtime = runtime.unwrap();
        for length in [1, 31, 32, 5000, 64 * 1024] {
            let packet = packet(&vec![7; length]).unwrap().to_vec();
            let read = runtime.block_on(read(&mut &packet[..], length));
            let answer = exchange(&mut Slow(io::Cursor::new(packet)), b"question");
            for message in [read.unwrap().unwrap(), answer.unwrap()] {
                assert_eq!(*message, vec![7; length]);
                // It has the room that it got at first.
                assert_eq!(message.capacity(), length + SPARE);
            }
        }
    }

    #[test]
    fn long_messages_arrive_and_incomplete_ones_do_not() {
        let long: Vec<u8> = (0..=255).cycle().take(300_000).collect();
        let mut packet = packet(&long).unwrap().to_vec();
        let ask = |packet: &[u8]| exchange(&mut Slow(io::Cursor::new(packet.to_vec())), b"");
        assert_eq!(*ask(&packet).unwrap(), long);
        packet.pop();
        assert!(ask(&packet).is_err());
        assert!(ask(&[0; 4]).is_err());
        assert!(ask(&[255; 4]).is_err());
    }

    #[test]
    fn message_grows_with_all_its_bytes() {
        let mut message = Message::default();
        for byte in 0..=255 {
            add(&mut message, &[byte]);
        }
        add(&mut message, &[1; 5000]);
        assert_eq!(message[..256], (0..=255).collect::<Vec<u8>>());
        assert_eq!(message.len(), 5256);
    }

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
