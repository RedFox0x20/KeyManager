//! Questions of work in the background, which a dialog of the window shows.
//!
//! They come from the work itself, and on Unix from OpenSSH, which the work has started.
//! On Windows, those of OpenSSH appear in small windows of their own.

use super::prompt::{Answer, Dialog, Reply};
use super::worker;
use crate::prompt::Prompt;
use egui::{Context, Ui};
use km_core::settings::Appearance;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

/// How often to look whether a question still matters.
const LOOK: Duration = Duration::from_millis(50);

struct Question {
    prompt: Prompt,
    answer: Sender<Option<Answer>>,
    /// Set when nobody waits for the answer any more.
    withdrawn: Arc<AtomicBool>,
}

/// Asks the user from another thread.
#[derive(Clone)]
pub struct Asker {
    questions: Sender<Question>,
    ctx: Context,
}

impl Asker {
    /// Waits for the answer. `None` means that the user refuses, or that the question does
    /// not matter any more, because of `is_over` or since the dialog is closed.
    pub fn ask(&self, prompt: Prompt, mut is_over: impl FnMut() -> bool) -> Option<Answer> {
        let (answer, answers) = channel();
        let withdrawn = Arc::new(AtomicBool::new(false));
        let question = Question {
            prompt,
            answer,
            withdrawn: Arc::clone(&withdrawn),
        };
        self.questions.send(question).ok()?;
        self.ctx.request_repaint();
        loop {
            match answers.recv_timeout(LOOK) {
                Ok(answer) => return answer,
                Err(RecvTimeoutError::Disconnected) => return None,
                Err(RecvTimeoutError::Timeout) if is_over() => {
                    withdrawn.store(true, Ordering::SeqCst);
                    self.ctx.request_repaint();
                    return None;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

struct Open {
    dialog: Dialog,
    question: Question,
    /// Nothing happens in the background until the user answers.
    _asking: worker::Running,
}

/// What became of the questions in this frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// There is none.
    Nothing,
    /// One waits for its answer.
    Question,
    /// The user has refused to answer one.
    Refused,
}

/// Receives the questions. Dropping it refuses all of them.
pub struct Questions {
    asker: Asker,
    waiting: Receiver<Question>,
    open: Option<Open>,
    /// The last question of the server that was answered. If it comes again, the answer
    /// was wrong.
    answered: Option<String>,
    #[cfg(unix)]
    place: socket::Place,
}

impl Questions {
    #[cfg_attr(
        not(unix),
        expect(clippy::unnecessary_wraps, reason = "the Unix version can fail")
    )]
    pub fn new(ctx: &Context) -> io::Result<Self> {
        let (questions, waiting) = channel();
        let asker = Asker {
            questions,
            ctx: ctx.clone(),
        };
        Ok(Self {
            #[cfg(unix)]
            place: socket::Place::open(asker.clone())?,
            asker,
            waiting,
            open: None,
            answered: None,
        })
    }

    pub fn asker(&self) -> Asker {
        self.asker.clone()
    }

    /// Where the programs that OpenSSH starts can ask, if they can do so here.
    #[cfg_attr(
        not(unix),
        expect(clippy::unused_self, reason = "has a place on Unix only")
    )]
    pub fn socket(&self) -> Option<&Path> {
        #[cfg(unix)]
        let socket = Some(self.place.socket());
        #[cfg(not(unix))]
        let socket = None;
        socket
    }

    /// Takes the next question if none is open.
    fn take_next(&mut self, ctx: &Context) {
        let is_over = |question: &Question| question.withdrawn.load(Ordering::SeqCst);
        self.open.take_if(|open| is_over(&open.question));
        if self.open.is_some() {
            return;
        }
        let Some(mut question) = self.waiting.try_iter().find(|next| !is_over(next)) else {
            return;
        };
        if let Prompt::Server(server) = &mut question.prompt {
            server.again = self.answered.as_ref() == Some(&server.question);
        }
        self.open = Some(Open {
            dialog: Dialog::new(question.prompt.clone(), Appearance::default()),
            question,
            _asking: worker::asking(ctx),
        });
    }

    /// Shows the question that waits for an answer.
    pub fn show(&mut self, ui: &mut Ui) -> Shown {
        self.take_next(ui.ctx());
        let Some(open) = &mut self.open else {
            return Shown::Nothing;
        };
        let Some(reply) = open.dialog.ask(ui) else {
            return Shown::Question;
        };
        if let Prompt::Server(server) = &open.question.prompt {
            self.answered = Some(server.question.clone());
        }
        let (shown, answer) = match reply {
            Reply::Refused => (Shown::Refused, None),
            Reply::Answered(answer) => (Shown::Question, Some(answer)),
        };
        // Fails only if nobody waits for it any more.
        let _ = open.question.answer.send(answer);
        self.open = None;
        ui.ctx().request_repaint();
        shown
    }
}

#[cfg(unix)]
mod socket {
    use super::Asker;
    use crate::prompt::Prompt;
    use crate::prompt::window::{ANSWERED, LONGEST, REFUSED};
    use km_platform::fs::private_temp_dir;
    use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zeroize::Zeroizing;

    /// Where questions arrive. Only programs of the user can get there, as the folder is
    /// private.
    pub struct Place {
        socket: PathBuf,
        is_closed: Arc<AtomicBool>,
        _folder: tempfile::TempDir,
    }

    impl Place {
        pub fn open(asker: Asker) -> io::Result<Self> {
            let folder = private_temp_dir("km-")?;
            let socket = folder.path().join("q");
            let listener = UnixListener::bind(&socket)?;
            let is_closed = Arc::new(AtomicBool::new(false));
            let closed = Arc::clone(&is_closed);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if closed.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        let asker = asker.clone();
                        // If the other end is gone, nobody needs the answer.
                        std::thread::spawn(move || serve(stream, &asker));
                    }
                }
            });
            Ok(Self {
                socket,
                is_closed,
                _folder: folder,
            })
        }

        pub fn socket(&self) -> &Path {
            &self.socket
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            self.is_closed.store(true, Ordering::SeqCst);
            // Wakes the thread, which then ends.
            let _ = UnixStream::connect(&self.socket);
        }
    }

    fn serve(mut stream: UnixStream, asker: &Asker) -> io::Result<()> {
        let mut line = String::new();
        let mut reader = BufReader::new(stream.try_clone()?).take(LONGEST.into());
        reader.read_line(&mut line)?;
        let prompt: Prompt = serde_json::from_str(&line)?;
        stream.set_nonblocking(true)?;
        // OpenSSH ends the program with the question, for example after a touch.
        let is_gone = || !matches!((&stream).read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock);
        let answer = asker.ask(prompt, is_gone);
        stream.set_nonblocking(false)?;
        let Some(answer) = answer else {
            return stream.write_all(&[REFUSED]);
        };
        let mut reply = Zeroizing::new(Vec::with_capacity(answer.as_bytes().len() + 1));
        reply.push(ANSWERED);
        reply.extend_from_slice(answer.as_bytes());
        stream.write_all(&reply)
    }
}

#[cfg(all(test, unix))]
// Only tests call these helpers, and a panic there names the line that failed.
#[expect(clippy::unwrap_used, reason = "a failed test helper should panic")]
mod tests {
    use super::*;
    use crate::prompt::{ServerQuestion, window};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::thread::JoinHandle;
    use std::time::Instant;

    type Asked = JoinHandle<Option<String>>;

    fn ask(socket: &Path, prompt: Prompt) -> Asked {
        let socket = socket.to_owned();
        std::thread::spawn(move || {
            let answer = window::ask(&socket, &prompt).unwrap()?;
            Some(String::from_utf8(answer.to_vec()).unwrap())
        })
    }

    fn password() -> Prompt {
        Prompt::Server(ServerQuestion {
            question: "me@web's password:".to_owned(),
            again: false,
        })
    }

    fn wait(harness: &mut Harness<'_, Questions>, done: impl Fn(&Harness<'_, Questions>) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done(harness) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
            harness.run_steps(1);
        }
    }

    fn harness() -> (Harness<'static, Questions>, std::path::PathBuf) {
        let questions = Questions::new(&Context::default()).unwrap();
        let socket = questions.socket().unwrap().to_owned();
        let show = |ui: &mut Ui, questions: &mut Questions| {
            questions.show(ui);
        };
        let harness = Harness::builder()
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui_state(show, questions);
        (harness, socket)
    }

    fn shows(harness: &Harness<'_, Questions>, text: &str) -> bool {
        harness.query_all_by_label_contains(text).next().is_some()
    }

    #[test]
    fn password_reaches_openssh_and_a_wrong_one_is_noticed() {
        let (mut harness, socket) = harness();
        for (text, is_again) in [("wrong", false), ("right", true)] {
            let asked = ask(&socket, password());
            wait(&mut harness, |h| shows(h, "me@web's password"));
            assert_eq!(shows(&harness, "did not accept that"), is_again);
            harness.get_by_label("Password of the server").focus();
            harness.run_steps(2);
            harness
                .get_by_label("Password of the server")
                .type_text(text);
            harness.run_steps(2);
            harness.get_by_label("Continue").click();
            wait(&mut harness, |_| asked.is_finished());
            assert_eq!(asked.join().unwrap().as_deref(), Some(text));
            // Otherwise the next round could still see this question.
            wait(&mut harness, |h| !shows(h, "me@web's password"));
        }
    }

    #[test]
    fn closed_dialog_refuses_and_a_question_can_be_taken_back() {
        let (mut harness, socket) = harness();
        // As when OpenSSH ends the program.
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        let text = serde_json::to_string(&Prompt::Touch("Touch it".to_owned())).unwrap();
        std::io::Write::write_all(&mut stream, format!("{text}\n").as_bytes()).unwrap();
        wait(&mut harness, |h| shows(h, "Touch it"));
        drop(stream);
        wait(&mut harness, |h| !shows(h, "Touch it"));

        let asked = ask(&socket, password());
        wait(&mut harness, |h| shows(h, "me@web's password"));
        drop(harness);
        assert_eq!(asked.join().unwrap(), None);
        assert!(!socket.exists());
    }
}
