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

/// Something that is read in the background. While it is read again, the page still has
/// what was there before, so that nothing disappears for a moment.
pub struct Latest<T> {
    shown: Option<Task<T>>,
    /// Takes the place of what is shown once it is there.
    next: Option<Task<T>>,
    is_outdated: bool,
}

impl<T> Default for Latest<T> {
    fn default() -> Self {
        Self {
            shown: None,
            next: None,
            is_outdated: false,
        }
    }
}

impl<T: Send + 'static> Latest<T> {
    /// Has it read again the next time that it is needed.
    pub const fn refresh(&mut self) {
        self.is_outdated = true;
    }

    /// Returns the newest that is there, and whether it is up to date. `start` reads it, if
    /// that is necessary. Call this once per frame.
    pub fn get(&mut self, start: impl Fn() -> Task<T>) -> (&mut Task<T>, bool) {
        if std::mem::take(&mut self.is_outdated) {
            // What is being read now may already be outdated too.
            self.shown
                .take_if(|shown| matches!(shown, Task::Running(_)));
            self.next = self.shown.is_some().then(&start);
        }
        if let Some(next) = &mut self.next {
            next.poll();
        }
        if let Some(next) = self.next.take_if(|next| !matches!(next, Task::Running(_))) {
            self.shown = Some(next);
        }
        let shown = self.shown.get_or_insert_with(start);
        shown.poll();
        let is_fresh = self.next.is_none() && !matches!(shown, Task::Running(_));
        (shown, is_fresh)
    }

    /// Something that was read already.
    #[cfg(test)]
    pub const fn done(value: T) -> Self {
        Self {
            shown: Some(Task::Done(value)),
            next: None,
            is_outdated: false,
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

/// What waits for an answer of the user.
const QUESTIONS: &str = "questions in the background";

/// Counts work of one kind in the background of one window while it exists.
pub struct Running(Counter);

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

/// Tells whether work that this window started is still running, and does not wait for the
/// user.
#[cfg(any(test, feature = "offscreen"))]
pub fn is_working(ctx: &egui::Context) -> bool {
    let count = |kind| Running::counter(ctx, kind).load(std::sync::atomic::Ordering::SeqCst);
    count(ALL) > 0 && !is_asking(ctx)
}

/// Counts as waiting for the user while it exists. Work that has a question does not go on
/// before the answer.
pub fn asking(ctx: &egui::Context) -> Running {
    Running::new(ctx, QUESTIONS)
}

/// Tells whether work waits for an answer of the user.
pub fn is_asking(ctx: &egui::Context) -> bool {
    Running::counter(ctx, QUESTIONS).load(std::sync::atomic::Ordering::SeqCst) > 0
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
    fn old_value_stays_until_the_new_one_is_there() {
        let ctx = egui::Context::default();
        let (sender, receiver) = channel::<()>();
        let receiver = std::sync::Arc::new(std::sync::Mutex::new(receiver));
        let mut latest = Latest::done(1);
        latest.refresh();
        let start = || {
            let receiver = receiver.clone();
            Task::spawn(&ctx, move || {
                receiver.lock().unwrap().recv().unwrap();
                2
            })
        };
        assert!(matches!(latest.get(start), (Task::Done(1), false)));
        sender.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !latest.get(start).1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(latest.get(start), (Task::Done(2), true)));
    }

    #[test]
    fn value_that_is_outdated_while_it_is_read_is_never_shown() {
        let ctx = egui::Context::default();
        let mut latest = Latest::default();
        latest.get(|| Task::spawn(&ctx, || 1));
        latest.refresh();
        let deadline = Instant::now() + Duration::from_secs(10);
        let start = || Task::spawn(&ctx, || 2);
        while !latest.get(start).1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(latest.get(start), (Task::Done(2), true)));
    }

    #[test]
    fn poll_reports_work_that_panicked() {
        let work = || -> u8 { panic!("expected by this test") };
        let task = finish(Task::spawn(&egui::Context::default(), work));
        assert!(matches!(task, Task::Failed));
    }
}
