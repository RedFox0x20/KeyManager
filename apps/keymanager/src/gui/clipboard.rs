//! Copies secrets, such as a passphrase or a decrypted text.
//!
//! Programs that remember what was copied are asked to leave a secret out. It is removed
//! after a minute, and when the program ends, unless something else was copied since then.
//! Everything that is not secret is copied with [`egui::Context::copy_text`].

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long a secret stays in the clipboard.
const LIFETIME: Duration = Duration::from_secs(60);
/// How long the end of the program waits until the clipboard is empty.
const PATIENCE: Duration = Duration::from_secs(2);

/// What was copied, until the window passes it on.
#[derive(Clone, Default)]
struct Waiting(Arc<Mutex<Option<Zeroizing<String>>>>);

impl Waiting {
    fn of(ctx: &egui::Context) -> Self {
        let id = egui::Id::unique("copied secret");
        ctx.data_mut(|data| data.get_temp_mut_or_default::<Self>(id).clone())
    }
}

/// Copies a secret. The window says whether it worked, so no other message is needed:
///
/// ```ignore
/// if ui.button("Copy").clicked() {
///     copy_secret(ui.ctx(), &passphrase);
/// }
/// ```
pub fn copy_secret(ctx: &egui::Context, secret: &str) {
    let waiting = Waiting::of(ctx);
    let mut place = waiting.0.lock().unwrap_or_else(PoisonError::into_inner);
    *place = Some(Zeroizing::new(secret.to_owned()));
}

/// Hands over what [`copy_secret`] got in this frame, once.
pub fn take_copied(ctx: &egui::Context) -> Option<Zeroizing<String>> {
    let waiting = Waiting::of(ctx);
    let mut place = waiting.0.lock().unwrap_or_else(PoisonError::into_inner);
    place.take()
}

/// A clipboard, as far as secrets need it. Tests have one of their own, because the real
/// one belongs to the user.
pub trait Board {
    /// Puts a secret there, and asks other programs not to remember it.
    fn set(&mut self, secret: &str) -> Result<(), String>;
    /// What is there now, if it is text.
    fn text(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self);
}

/// The clipboard of the desktop.
struct Desktop(arboard::Clipboard);

impl Board for Desktop {
    fn set(&mut self, secret: &str) -> Result<(), String> {
        let set = self.0.set();
        #[cfg(windows)]
        let set = arboard::SetExtWindows::exclude_from_monitoring(set);
        #[cfg(target_os = "macos")]
        let set = arboard::SetExtApple::exclude_from_history(set);
        #[cfg(all(unix, not(target_os = "macos")))]
        let set = arboard::SetExtLinux::exclude_from_history(set);
        set.text(secret).map_err(|error| error.to_string())
    }

    fn text(&mut self) -> Option<Zeroizing<String>> {
        self.0.get_text().map(Zeroizing::new).ok()
    }

    fn clear(&mut self) {
        // Nothing more can be done if the system refuses.
        let _ = self.0.clear();
    }
}

fn desktop() -> Option<Box<dyn Board>> {
    let board = arboard::Clipboard::new().ok()?;
    Some(Box::new(Desktop(board)))
}

/// What became of a secret that was to be copied.
pub enum Outcome {
    Copied,
    /// The clipboard cannot be reached, so the toolkit has to copy this. It cannot be
    /// removed later.
    Unreachable(Zeroizing<String>),
    Failed(String),
}

/// Opens a clipboard when it is needed.
type Open = Box<dyn Fn() -> Option<Box<dyn Board>> + Send>;

/// The clipboard for secrets. It works in the background, because another program can take
/// long to say what it copied.
pub struct Clipboard {
    secrets: Sender<Zeroizing<String>>,
    outcomes: Receiver<Outcome>,
}

impl Clipboard {
    /// The clipboard that the user works with. Only for a real window.
    pub fn of_desktop(ctx: &egui::Context) -> Self {
        Self::start(ctx, Box::new(desktop), LIFETIME)
    }

    fn start(ctx: &egui::Context, open: Open, lifetime: Duration) -> Self {
        let (secrets, orders) = channel();
        let (results, outcomes) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            serve(&open, &orders, lifetime, |outcome| {
                // Sending fails only when the window is gone.
                let _ = results.send(outcome);
                ctx.request_repaint();
            });
        });
        Self { secrets, outcomes }
    }

    pub fn copy(&self, secret: Zeroizing<String>) {
        // The other side only ends after this one.
        let _ = self.secrets.send(secret);
    }

    /// Returns what became of a secret, once for each.
    pub fn outcome(&self) -> Option<Outcome> {
        self.outcomes.try_recv().ok()
    }

    /// Removes what is left of a secret. Call this before the program ends.
    pub fn finish(self) {
        drop(self.secrets);
        let end = Instant::now() + PATIENCE;
        let left = || end.saturating_duration_since(Instant::now());
        while self.outcomes.recv_timeout(left()).is_ok() {}
    }
}

/// Copies secrets, and removes each one when its time is over.
fn serve(
    open: &Open,
    orders: &Receiver<Zeroizing<String>>,
    lifetime: Duration,
    report: impl Fn(Outcome),
) {
    let mut board = None;
    let mut held: Option<(Zeroizing<String>, Instant)> = None;
    loop {
        let order = match &held {
            Some((_, end)) => orders.recv_timeout(end.saturating_duration_since(Instant::now())),
            None => orders.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match order {
            Ok(secret) => {
                if board.is_none() {
                    board = open();
                }
                let Some(board) = &mut board else {
                    report(Outcome::Unreachable(secret));
                    continue;
                };
                report(match board.set(&secret) {
                    Ok(()) => {
                        held = Some((secret, Instant::now() + lifetime));
                        Outcome::Copied
                    }
                    Err(error) => Outcome::Failed(error),
                });
            }
            Err(reason) => {
                if let (Some(board), Some((secret, _))) = (&mut board, held.take())
                    && board.text().is_some_and(|text| is_same(&text, &secret))
                {
                    board.clear();
                }
                if reason == RecvTimeoutError::Disconnected {
                    return;
                }
            }
        }
    }
}

/// Some systems change how lines end.
fn is_same(one: &str, other: &str) -> bool {
    one.lines().eq(other.lines())
}

/// A clipboard for tests, which nobody else sees.
#[cfg(test)]
pub mod fake {
    use super::{Board, Clipboard};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    pub struct Fake(Arc<Mutex<Option<String>>>);

    impl Fake {
        pub fn content(&self) -> Option<String> {
            self.0.lock().unwrap().clone()
        }

        /// As if another program copied something.
        pub fn copy_elsewhere(&self, text: &str) {
            *self.0.lock().unwrap() = Some(text.to_owned());
        }

        pub fn start(&self, ctx: &egui::Context, lifetime: Duration) -> Clipboard {
            let fake = self.clone();
            let open = move || Some(Box::new(fake.clone()) as Box<dyn Board>);
            Clipboard::start(ctx, Box::new(open), lifetime)
        }
    }

    impl Board for Fake {
        fn set(&mut self, secret: &str) -> Result<(), String> {
            self.copy_elsewhere(secret);
            Ok(())
        }

        fn text(&mut self) -> Option<Zeroizing<String>> {
            self.content().map(Zeroizing::new)
        }

        fn clear(&mut self) {
            *self.0.lock().unwrap() = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::*;

    const LONG: Duration = Duration::from_secs(600);

    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn copy(clipboard: &Clipboard, secret: &str) -> Outcome {
        clipboard.copy(Zeroizing::new(secret.to_owned()));
        let patience = Duration::from_secs(20);
        clipboard.outcomes.recv_timeout(patience).unwrap()
    }

    #[test]
    fn secret_disappears_when_its_time_is_over() {
        let board = Fake::default();
        let clipboard = board.start(&egui::Context::default(), Duration::from_millis(1));
        assert!(matches!(copy(&clipboard, "secret"), Outcome::Copied));
        wait_for("the secret stays", || board.content().is_none());
    }

    #[test]
    fn secret_disappears_when_the_program_ends() {
        let board = Fake::default();
        let clipboard = board.start(&egui::Context::default(), LONG);
        copy(&clipboard, "one\ntwo");
        // As Windows returns it.
        board.copy_elsewhere("one\r\ntwo");
        clipboard.finish();
        assert_eq!(board.content(), None);
    }

    #[test]
    fn what_was_copied_later_stays() {
        let board = Fake::default();
        let clipboard = board.start(&egui::Context::default(), LONG);
        copy(&clipboard, "secret");
        board.copy_elsewhere("something else");
        clipboard.finish();
        assert_eq!(board.content().as_deref(), Some("something else"));
    }

    #[test]
    fn secret_comes_back_if_there_is_no_clipboard() {
        let clipboard = Clipboard::start(&egui::Context::default(), Box::new(|| None), LONG);
        let outcome = copy(&clipboard, "secret");
        assert!(matches!(outcome, Outcome::Unreachable(text) if *text == "secret"));
    }
}
