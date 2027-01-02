//! Asks in a window that is open already, and that started OpenSSH. OpenSSH starts us again
//! for each question, and we pass it on through a socket in a private folder of the window.
//!
//! The question is one line of JSON. The answer is a byte that says whether there is one,
//! and then the answer itself. Closing the connection takes the question back.

use super::Prompt;
use anyhow::{Context as _, Result, bail};
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use zeroize::Zeroizing;

/// The user has answered.
pub const ANSWERED: u8 = b'+';
/// The user has refused.
pub const REFUSED: u8 = b'-';
/// More than any passphrase has. The memory for it is reserved at once, as growing would
/// leave copies behind.
pub const LONGEST: u16 = 16 * 1024;

/// Asks the window behind this socket. `None` means that the user refuses.
pub fn ask(socket: &Path, prompt: &Prompt) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut stream = UnixStream::connect(socket).context("the window is gone")?;
    let mut question = serde_json::to_vec(prompt)?;
    question.push(b'\n');
    stream.write_all(&question)?;
    let mut kind = [0];
    stream
        .read_exact(&mut kind)
        .context("the window gave no answer")?;
    match kind[0] {
        REFUSED => Ok(None),
        ANSWERED => {
            let mut answer = Zeroizing::new(Vec::with_capacity(LONGEST.into()));
            stream.take(LONGEST.into()).read_to_end(&mut answer)?;
            Ok(Some(answer))
        }
        _ => bail!("the answer of the window is not understood"),
    }
}
