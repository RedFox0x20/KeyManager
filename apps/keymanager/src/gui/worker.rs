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
    /// Starts the work and repaints the window once it is finished.
    pub fn spawn(ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        #[cfg(any(test, feature = "offscreen"))]
        let running = Running::new(&ctx);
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

/// Counts the work in the background of one window while it exists.
#[cfg(any(test, feature = "offscreen"))]
struct Running(Counter);

#[cfg(any(test, feature = "offscreen"))]
type Counter = std::sync::Arc<std::sync::atomic::AtomicUsize>;

#[cfg(any(test, feature = "offscreen"))]
impl Running {
    fn counter(ctx: &egui::Context) -> Counter {
        let id = egui::Id::unique("work in the background");
        ctx.data_mut(|data| data.get_temp_mut_or_default::<Counter>(id).clone())
    }

    fn new(ctx: &egui::Context) -> Self {
        let counter = Self::counter(ctx);
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(counter)
    }
}

#[cfg(any(test, feature = "offscreen"))]
impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Tells whether work that this window started is still running.
#[cfg(any(test, feature = "offscreen"))]
pub fn is_working(ctx: &egui::Context) -> bool {
    Running::counter(ctx).load(std::sync::atomic::Ordering::SeqCst) > 0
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
