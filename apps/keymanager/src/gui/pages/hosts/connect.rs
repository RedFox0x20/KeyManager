//! Asks as whom to connect to a host, and opens the session in a terminal.

use super::open_terminal;
use crate::cli::ssh::client;
use crate::gui::dialogs::{Action, Dialogs};
#[cfg(unix)]
use crate::gui::handoff::{Handoff, PATIENCE};
use crate::gui::notice::Notices;
use crate::gui::pages::Shared;
use crate::gui::theme::Tone;
#[cfg(not(unix))]
use crate::gui::widgets::description;
#[cfg(unix)]
use crate::gui::widgets::{SecretInput, field_width};
use crate::gui::widgets::{buttons, callout, text_field};
use crate::gui::worker::Task;
use crate::messages::printable;
use egui::Ui;
use egui::text::{CCursor, CCursorRange};
use egui::text_edit::TextEditState;
use km_platform::paths::Paths;
use km_ssh::config::check_user_name;

/// The question before a session.
struct Connect {
    host: String,
    user: String,
    /// The user that OpenSSH would choose.
    usual: Option<String>,
    /// Finds out that user.
    looking: Option<Task<Result<String, String>>>,
    #[cfg(unix)]
    password: SecretInput,
    problem: Option<String>,
}

impl Connect {
    fn new(ui: &Ui, host: &str, paths: &Paths) -> Self {
        let (client, name) = (client(paths), host.to_owned());
        let find = move || {
            let login = client.login_name(&name);
            login.map(|login| login.user).map_err(|e| e.to_string())
        };
        Self {
            host: host.to_owned(),
            user: String::new(),
            usual: None,
            looking: Some(Task::spawn(ui.ctx(), find)),
            #[cfg(unix)]
            password: SecretInput::default(),
            problem: None,
        }
    }

    /// Fills in the usual user, unless somebody typed another one in the meantime.
    /// Returns whether it did.
    fn update(&mut self) -> bool {
        let Some(mut task) = self.looking.take() else {
            return false;
        };
        let was_empty = self.user.is_empty();
        task.poll();
        match task {
            Task::Running(_) => self.looking = Some(task),
            Task::Done(Ok(user)) => {
                if self.user.is_empty() {
                    self.user.clone_from(&user);
                }
                self.usual = Some(user);
            }
            Task::Done(Err(problem)) => self.problem = Some(problem),
            Task::Failed => {
                self.problem = Some("The configuration could not be read.".to_owned());
            }
        }
        was_empty && !self.user.is_empty()
    }

    /// The user, if it is another one than OpenSSH would choose anyway.
    fn other_user(&self) -> Option<&str> {
        let user = self.user.trim();
        (self.usual.as_deref() != Some(user)).then_some(user)
    }
}

/// The arguments for our own command in the terminal.
fn arguments<'a>(host: &'a str, user: Option<&'a str>, socket: Option<&'a str>) -> Vec<String> {
    let mut arguments: Vec<_> = ["ssh", "host", "connect", "--wait-on-error"]
        .map(str::to_owned)
        .into();
    // In one word, whatever they start with.
    arguments.extend(user.map(|user| format!("--user={user}")));
    arguments.extend(socket.map(|socket| format!("--password-from={socket}")));
    arguments.push(host.to_owned());
    arguments
}

/// Moves the cursor of a field behind its text. The field had the focus already while it
/// was empty, and what is typed next would come before the text otherwise.
fn cursor_to_end(ui: &Ui, field: egui::Id, text: &str) {
    if let Some(mut state) = TextEditState::load(ui.ctx(), field) {
        let end = CCursor::new(text.chars().count());
        state.cursor.set_char_range(Some(CCursorRange::one(end)));
        state.store(ui.ctx(), field);
    }
}

/// The sessions that the page opens.
#[derive(Default)]
pub(super) struct Sessions {
    dialogs: Dialogs<Connect>,
    /// Passwords that OpenSSH has not fetched yet.
    #[cfg(unix)]
    passwords: Vec<Handoff>,
}

impl Sessions {
    pub(super) fn collect(&mut self, notices: &mut Notices) {
        self.dialogs.collect(notices);
        #[cfg(unix)]
        self.passwords.retain(|password| !password.is_over());
    }

    /// Asks as whom to connect to this host.
    pub(super) fn ask(&mut self, ui: &Ui, host: &str, paths: &Paths) {
        self.dialogs.open(Connect::new(ui, host, paths));
    }

    pub(super) fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        #[cfg(unix)]
        let passwords = &mut self.passwords;
        self.dialogs
            .show(ui.ctx(), "connect-to-host", 420.0, |ui, connect| {
                let is_filled = connect.update();
                ui.heading(format!("Connect to {}", printable(&connect.host)));
                let field = text_field(ui, "User name", &mut connect.user, "");
                if is_filled {
                    cursor_to_end(ui, field.id, &connect.user);
                }
                #[cfg(unix)]
                {
                    let width = field_width(ui);
                    let hint = "You are asked if it is needed";
                    connect
                        .password
                        .show_with(ui, "Password (optional)", width, hint);
                }
                #[cfg(not(unix))]
                description(
                    ui,
                    "If the server wants a password, the console asks for it.",
                );
                if let Some(problem) = &connect.problem {
                    callout(ui, Tone::Error, problem);
                }
                let is_ready = check_user_name(connect.user.trim()).is_ok();
                match buttons(ui, "Connect", is_ready) {
                    (true, _) => Action::Close,
                    (_, true) => {
                        #[cfg(unix)]
                        let result = open(connect, passwords, shared);
                        #[cfg(not(unix))]
                        let result = open(connect, shared);
                        match result {
                            Ok(()) => Action::Close,
                            Err(problem) => {
                                connect.problem = Some(problem);
                                Action::None
                            }
                        }
                    }
                    _ => Action::None,
                }
            });
    }
}

#[cfg(unix)]
fn open(
    connect: &mut Connect,
    passwords: &mut Vec<Handoff>,
    shared: &Shared,
) -> Result<(), String> {
    let mut password = None;
    if !connect.password.is_empty() {
        let handoff = Handoff::new(connect.password.take(), PATIENCE);
        password = Some(handoff.map_err(|e| format!("cannot pass the password on: {e}"))?);
    }
    let socket = password.as_ref().map(|password| password.socket().to_str());
    let socket = socket.map(|path| path.ok_or("the temporary folder has an unusual name"));
    let arguments = arguments(&connect.host, connect.other_user(), socket.transpose()?);
    open_terminal(shared, &arguments)?;
    passwords.extend(password);
    Ok(())
}

#[cfg(not(unix))]
fn open(connect: &Connect, shared: &Shared) -> Result<(), String> {
    open_terminal(
        shared,
        &arguments(&connect.host, connect.other_user(), None),
    )
}

#[cfg(all(test, unix))]
// Only tests call these helpers, and a panic there names the line that failed.
#[expect(clippy::unwrap_used, reason = "a failed test helper should panic")]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use crate::prompt::{Prompt, ServerQuestion, window};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};
    use km_testkit::{Sandbox, have_tools};

    fn user(harness: &Harness<'_, Pages>) -> Option<String> {
        let field = harness.query_by_label("User name")?;
        field.accesskit_node().value()
    }

    /// The page with the dialog for the host `web`, and a program in place of the terminal
    /// that writes down its arguments.
    fn dialog(sandbox: &Sandbox) -> Harness<'static, Pages> {
        let paths = Paths::below(sandbox.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        std::fs::write(paths.ssh_config(), "Host web\n  User me\n").unwrap();
        let script = "shift\nprintf '%s\\n' \"$@\" > \"$0.new\"\nmv \"$0.new\" \"$0.out\"\n";
        let terminal = sandbox.write("terminal", script);
        let mut harness = open(Page::Hosts, paths);
        let shared = &mut harness.state_mut().shared;
        shared.tailscale = None;
        shared.settings.terminal = Some(format!("sh {}", terminal.display()));
        wait(&mut harness, |h| {
            h.query_all_by_label_contains("  Connect").next().is_some()
        });
        // Devices of a Tailscale network on this computer come after the host.
        let button = harness.query_all_by_label_contains("  Connect").next();
        button.unwrap().click();
        wait(&mut harness, |h| user(h).as_deref() == Some("me"));
        harness
    }

    fn type_into(harness: &mut Harness<'_, Pages>, field: &str, text: &str) {
        harness.get_by_label(field).focus();
        harness.run_steps(2);
        harness.get_by_label(field).type_text(text);
        harness.run_steps(2);
    }

    /// Connects, and returns the arguments that reached the terminal.
    fn connect(harness: &mut Harness<'_, Pages>, sandbox: &Sandbox) -> Vec<String> {
        // The dialog is above the page, and its button comes last.
        let button = harness.query_all_by_label("Connect").last();
        button.unwrap().click();
        let output = sandbox.path().join("terminal.out");
        wait(harness, |h| output.exists() && user(h).is_none());
        let text = std::fs::read_to_string(output).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    #[test]
    fn usual_user_is_filled_in_and_not_repeated() {
        if !have_tools(&["ssh"]) {
            return;
        }
        let sandbox = Sandbox::new();
        let mut harness = dialog(&sandbox);
        let given = connect(&mut harness, &sandbox);
        assert_eq!(given, ["ssh", "host", "connect", "--wait-on-error", "web"]);
        assert!(harness.state().hosts.sessions.passwords.is_empty());
    }

    #[test]
    fn what_is_typed_comes_after_a_name_that_arrives_late() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Hosts, Paths::below(dir.path()));
        let (sender, receiver) = std::sync::mpsc::channel();
        let looking = Task::spawn(&harness.ctx, move || receiver.recv().unwrap());
        harness.state_mut().hosts.sessions.dialogs.open(Connect {
            host: "web".to_owned(),
            user: String::new(),
            usual: None,
            looking: Some(looking),
            password: SecretInput::default(),
            problem: None,
        });
        harness.run_steps(2);
        harness.get_by_label("User name").focus();
        harness.run_steps(3);
        sender.send(Ok("me".to_owned())).unwrap();
        wait(&mut harness, |h| user(h).as_deref() == Some("me"));
        type_into(&mut harness, "User name", "2");
        assert_eq!(user(&harness).as_deref(), Some("me2"));
    }

    #[test]
    fn other_user_and_password_reach_the_terminal() {
        if !have_tools(&["ssh"]) {
            return;
        }
        let sandbox = Sandbox::new();
        let mut harness = dialog(&sandbox);
        type_into(&mut harness, "User name", "2");
        type_into(&mut harness, "Password (optional)", "s3cret");
        let given = connect(&mut harness, &sandbox);
        assert_eq!(given[4], "--user=me2");
        assert!(!given.concat().contains("s3cret"));
        let arguments: Vec<_> = given.iter().map(String::as_str).collect();
        crate::cli::check_arguments(&arguments).unwrap();

        let socket = given[5].strip_prefix("--password-from=").unwrap();
        let question = Prompt::Server(ServerQuestion {
            question: String::new(),
            again: false,
        });
        let answer = window::ask(socket.as_ref(), &question).unwrap().unwrap();
        assert_eq!(answer.as_slice(), b"s3cret");
        wait(&mut harness, |h| {
            h.state().hosts.sessions.passwords.is_empty()
        });
    }
}
