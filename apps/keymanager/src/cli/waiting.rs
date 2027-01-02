//! Shows on a terminal that a command is still at work.

use crate::messages::ask;
use km_files::progress::Progress;
use std::io::{self, IsTerminal};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How often the line on the terminal changes.
const STEP: Duration = Duration::from_secs(1);

/// The line that tells what takes so long.
fn line(what: &str, time: Duration, done: Option<f32>) -> String {
    let time = time.as_secs();
    match done {
        Some(done) => format!("{what}… {:.0} %, {time} s", done * 100.0),
        None => format!("{what}… {time} s"),
    }
}

/// Does something that can take long. After a second, `show` gets a line that tells
/// what is being done and for how long, and then another one after each `step`. It
/// ends with an empty one, if there was any.
fn watched<T>(
    what: &str,
    progress: Option<&Progress>,
    step: Duration,
    mut show: impl FnMut(&str) + Send,
    work: impl FnOnce() -> T,
) -> T {
    let start = Instant::now();
    let (running, ended) = channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut is_shown = false;
            while ended.recv_timeout(step) == Err(RecvTimeoutError::Timeout) {
                let done = progress.and_then(Progress::fraction);
                show(&line(what, start.elapsed(), done));
                is_shown = true;
            }
            if is_shown {
                show("");
            }
        });
        // Dropped after the work, also when it panics, which ends the thread. The
        // scope waits for it, so the line is gone before anything else is shown.
        let _running = running;
        work()
    })
}

/// Does something that can take long, and shows on the terminal that it goes on. The
/// work must neither ask nor tell anything there. Scripts see nothing of this.
pub fn waiting<T>(
    is_json: bool,
    what: &str,
    progress: Option<&Progress>,
    work: impl FnOnce() -> T,
) -> T {
    if is_json || !io::stderr().is_terminal() {
        return work();
    }
    let mut width = 0;
    let show = |text: &str| {
        // Spaces cover the line before. Not every console knows a code for that.
        ask(&format!("\r{:width$}\r{text}", ""));
        width = text.chars().count();
    };
    watched(what, progress, STEP, show, work)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(work: Duration) -> Vec<String> {
        let mut lines = Vec::new();
        let show = |text: &str| lines.push(text.to_owned());
        let step = Duration::from_millis(100);
        let result = watched("Asking a server", None, step, show, || {
            std::thread::sleep(work);
            7
        });
        assert_eq!(result, 7);
        lines
    }

    #[test]
    fn long_work_is_shown_until_it_ends() {
        let lines = shown(Duration::from_millis(450));
        assert!(lines.len() >= 2, "{lines:?}");
        assert_eq!(lines[0], "Asking a server… 0 s");
        assert_eq!(
            lines.iter().position(String::is_empty),
            Some(lines.len() - 1)
        );
    }

    #[test]
    fn short_work_leaves_no_trace() {
        assert_eq!(shown(Duration::ZERO), Vec::<String>::new());
    }

    #[test]
    fn line_tells_how_much_is_done() {
        let time = Duration::from_secs(12);
        assert_eq!(line("Packing", time, Some(0.5)), "Packing… 50 %, 12 s");
        assert_eq!(line("Packing", time, None), "Packing… 12 s");
    }
}
