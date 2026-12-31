//! Runs slow work outside the user interface thread.

use std::sync::mpsc::{Receiver, TryRecvError, channel};

/// A result that is being computed in the background.
pub enum Task<T> {
    Running(Receiver<T>),
    Done(T),
    /// The background thread ended without a result.
    Failed,
}

impl<T: Send + 'static> Task<T> {
    /// Does something for the user, such as creating a key or saving a file. The window
    /// asks before it closes while this runs, because closing would stop it. For
    /// anything that only reads or checks, there is [`Self::spawn`].
    pub fn action(ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let running = Running::new(ctx, ACTIONS);
        Self::spawn(ctx, move || {
            let _running = running;
            work()
        })
    }

    /// Starts the work and repaints the window once it is finished.
    pub fn spawn(ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        #[cfg(any(test, feature = "offscreen"))]
        let running = Running::new(&ctx, ALL);
        std::thread::spawn(move || {
            // Dropped after the repaint is requested, so that nobody sees
            // that the work has ended without seeing the request.
            #[cfg(any(test, feature = "offscreen"))]
            let _running = running;
            // Dropped last, also when `work` panics, so the window notices.
            let _repaint = RepaintOnDrop(ctx);
            // Sending fails only when the result is no longer wanted.
            let _ = sender.send(work());
            drop(sender);
        });
        Self::Running(receiver)
    }

    /// Collects the result if it has arrived. Call this once per frame.
    pub fn poll(&mut self) {
        if let Self::Running(receiver) = self {
            match receiver.try_recv() {
                Ok(value) => *self = Self::Done(value),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => *self = Self::Failed,
            }
        }
    }
}

/// Work that ends with a message for the user.
pub type Work = Task<Result<String, String>>;

struct RepaintOnDrop(egui::Context);

impl Drop for RepaintOnDrop {
    fn drop(&mut self) {
        self.0.request_repaint();
    }
}

/// Everything in the background.
#[cfg(any(test, feature = "offscreen"))]
const ALL: &str = "work in the background";
/// What the user started.
const ACTIONS: &str = "actions in the background";

/// Counts work of one kind in the background of one window while it exists.
struct Running(Counter);

type Counter = std::sync::Arc<std::sync::atomic::AtomicUsize>;

impl Running {
    fn counter(ctx: &egui::Context, kind: &str) -> Counter {
        let id = egui::Id::unique(kind);
        ctx.data_mut(|data| data.get_temp_mut_or_default::<Counter>(id).clone())
    }

    fn new(ctx: &egui::Context, kind: &str) -> Self {
        let counter = Self::counter(ctx, kind);
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Tells whether work that this window started is still running.
#[cfg(any(test, feature = "offscreen"))]
pub fn is_working(ctx: &egui::Context) -> bool {
    Running::counter(ctx, ALL).load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// Tells whether something that the user started with [`Task::action`] is still running.
pub fn is_acting(ctx: &egui::Context) -> bool {
    Running::counter(ctx, ACTIONS).load(std::sync::atomic::Ordering::SeqCst) > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn finish<T: Send + 'static>(mut task: Task<T>) -> Task<T> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while matches!(task, Task::Running(_)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
            task.poll();
        }
        task
    }

    #[test]
    fn poll_returns_the_result_of_the_work() {
        let task = finish(Task::spawn(&egui::Context::default(), || 42));
        assert!(matches!(task, Task::Done(42)));
    }

    #[test]
    fn poll_reports_work_that_panicked() {
        let work = || -> u8 { panic!("expected by this test") };
        let task = finish(Task::spawn(&egui::Context::default(), work));
        assert!(matches!(task, Task::Failed));
    }
}
