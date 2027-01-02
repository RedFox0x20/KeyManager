//! Lets another thread watch slow work and stop it.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug, Default)]
struct State {
    done: AtomicU64,
    total: AtomicU64,
    cancelled: AtomicBool,
}

/// How many bytes are finished. Copies refer to the same work.
#[derive(Debug, Clone, Default)]
pub struct Progress(Arc<State>);

impl Progress {
    /// Announces more bytes.
    pub fn expect(&self, bytes: u64) {
        self.0.total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// The finished part between 0 and 1, or `None` if the size is unknown.
    #[must_use]
    pub fn fraction(&self) -> Option<f32> {
        // A power of two that an `f32` holds exactly, and finer than any screen.
        const PARTS: u16 = 1 << 15;

        let total = self.0.total.load(Ordering::Relaxed);
        let done = self.0.done.load(Ordering::Relaxed);
        // More can be done than was announced, if a file grew in the meantime.
        let parts = (u128::from(done) * u128::from(PARTS)).checked_div(total.into())?;
        let parts = u16::try_from(parts).map_or(PARTS, |parts| parts.min(PARTS));
        Some(f32::from(parts) / f32::from(PARTS))
    }

    /// Makes the work fail at its next step.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Relaxed);
    }

    /// Whether [`cancel`](Self::cancel) was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::Relaxed)
    }

    fn advance(&self, bytes: usize) -> io::Result<usize> {
        if self.is_cancelled() {
            return Err(io::Error::other("cancelled"));
        }
        self.0.done.fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(bytes)
    }

    /// Counts the bytes that are read.
    pub fn reader<R>(&self, inner: R) -> Counted<R> {
        Counted {
            inner,
            progress: self.clone(),
        }
    }
}

/// Reports to a [`Progress`] what passes through.
#[derive(Debug)]
pub struct Counted<T> {
    inner: T,
    progress: Progress,
}

impl<T> Counted<T> {
    /// Returns the inner value.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.inner.read(buffer)?;
        self.progress.advance(size)
    }
}

impl<R: Seek> Seek for Counted<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

/// Copies everything, and tells failures of the two sides apart.
pub(crate) fn copy<E>(
    input: &mut impl Read,
    output: &mut impl Write,
    read_error: impl Fn(io::Error) -> E,
    write_error: impl Fn(io::Error) -> E,
) -> Result<(), E> {
    let mut buffer = zeroize::Zeroizing::new(vec![0; 64 * 1024]);
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(size) => output.write_all(&buffer[..size]).map_err(&write_error)?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(read_error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_counts_and_stops_the_work() {
        let progress = Progress::default();
        assert_eq!(progress.fraction(), None);
        progress.expect(4);
        let mut reader = progress.reader(&b"abcd"[..]);
        reader.read_exact(&mut [0; 2]).unwrap();
        assert_eq!(progress.fraction(), Some(0.5));
        progress.cancel();
        assert!(reader.read_exact(&mut [0; 2]).is_err());
    }

    #[test]
    fn progress_never_exceeds_the_whole() {
        let progress = Progress::default();
        progress.expect(1);
        progress
            .reader(&[0; 9][..])
            .read_exact(&mut [0; 9])
            .unwrap();
        assert_eq!(progress.fraction(), Some(1.0));
    }
}
