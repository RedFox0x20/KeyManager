//! Dialogs of a page, and the work that they start.

use super::notice::Notices;
use super::theme::Tone;
use super::widgets::{announced_callout, form_dialog, start_again, working};
use super::worker::{Task, Work};
use crate::messages::printable_lines;
use egui::{Context, Ui};

/// What the user did in a dialog.
pub enum Action {
    None,
    /// Closes the dialog without doing anything.
    Close,
    /// Does this in the background. The dialog closes when it has worked.
    Run(Work),
    /// The contents were replaced, for example by the next step.
    Next,
}

struct Open<D> {
    contents: D,
    work: Option<Work>,
    /// Why the last attempt failed.
    problem: Option<String>,
    /// Whether the contents are new or the last attempt failed, so that the first field
    /// gets the focus.
    is_new: bool,
}

/// The dialog of a page, if one is open, and the work that the page does. `D` is what the
/// dialog is about, usually an enum with a variant for each kind of dialog.
///
/// A dialog stays open while its work runs, and closes when that has worked. If it fails,
/// the dialog says why and keeps the input, except for passphrases, which were handed
/// over. The user can also let the work go on without the dialog. Several jobs can run at
/// the same time, and the notices show how they ended.
///
/// ```ignore
/// #[derive(Default)]
/// struct Things {
///     dialogs: Dialogs<Dialog>,
/// }
///
/// impl Things {
///     /// `Pages::collect` calls this in every frame, also while another page is open.
///     pub fn collect(&mut self, shared: &mut Shared) {
///         if self.dialogs.collect(&mut shared.notices) {
///             self.list = None;
///         }
///     }
///
///     pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
///         if ui.button("Delete").clicked() {
///             self.dialogs.open(Dialog::Delete(name));
///         }
///         self.dialogs.show(ui.ctx(), "things-dialog", 420.0, |ui, dialog| match dialog {
///             Dialog::Delete(name) => {
///                 ui.heading(format!("Delete {name}?"));
///                 match delete_buttons(ui, "Delete", true) {
///                     (true, _) => Action::Close,
///                     (_, true) => Action::Run(Task::action(ui.ctx(), move || delete(name))),
///                     _ => Action::None,
///                 }
///             }
///         });
///     }
/// }
/// ```
pub struct Dialogs<D> {
    open: Option<Open<D>>,
    /// Work without a dialog.
    jobs: Vec<Work>,
    /// Whether the dialog was drawn since the last call of `collect`.
    was_drawn: bool,
}

impl<D> Default for Dialogs<D> {
    fn default() -> Self {
        Self::new()
    }
}

/// The result of work that has ended.
fn finished(work: &mut Work) -> Option<Result<String, String>> {
    work.poll();
    match work {
        Task::Running(_) => None,
        Task::Done(result) => Some(std::mem::replace(result, Ok(String::new()))),
        Task::Failed => Some(Err("The operation failed unexpectedly.".to_owned())),
    }
}

impl<D> Dialogs<D> {
    pub const fn new() -> Self {
        Self {
            open: None,
            jobs: Vec::new(),
            was_drawn: false,
        }
    }

    /// Opens a dialog in place of the one that may be open. The work of that one goes on.
    pub fn open(&mut self, contents: D) {
        self.close();
        self.open = Some(Open {
            contents,
            work: None,
            problem: None,
            is_new: true,
        });
    }

    /// Closes the dialog. Its work goes on.
    pub fn close(&mut self) {
        let work = self.open.take().and_then(|open| open.work);
        self.jobs.extend(work);
    }

    /// What the open dialog is about.
    pub fn current(&mut self) -> Option<&mut D> {
        self.open.as_mut().map(|open| &mut open.contents)
    }

    /// Does work that needs no dialog.
    pub fn run(&mut self, work: Work) {
        self.jobs.push(work);
    }

    /// Whether work is running, with or without a dialog.
    pub fn is_working(&self) -> bool {
        !self.jobs.is_empty() || self.open.as_ref().is_some_and(|open| open.work.is_some())
    }

    /// Takes the results of work that has ended, and tells the user. Returns whether there
    /// were any, so that the page reads its lists again. Call this in every frame.
    pub fn collect(&mut self, notices: &mut Notices) -> bool {
        let before = self.jobs.len();
        self.jobs.retain_mut(|work| match finished(work) {
            None => true,
            Some(result) => {
                notices.result(result);
                false
            }
        });
        let mut has_ended = self.jobs.len() < before;
        let was_drawn = std::mem::take(&mut self.was_drawn);
        if let Some(open) = &mut self.open
            && let Some(result) = open.work.as_mut().and_then(finished)
        {
            has_ended = true;
            open.work = None;
            match result {
                Ok(text) => {
                    notices.success(text);
                    self.open = None;
                }
                Err(text) => {
                    if !was_drawn {
                        // The user is on another page.
                        notices.error(text.clone());
                    }
                    open.problem = Some(printable_lines(&text));
                    open.is_new = true;
                }
            }
        }
        has_ended
    }

    /// Draws the open dialog. `id` is unique in the window, and `contents` draws the
    /// fields and [`super::widgets::buttons`].
    pub fn show(
        &mut self,
        ctx: &Context,
        id: &str,
        width: f32,
        contents: impl FnOnce(&mut Ui, &mut D) -> Action,
    ) {
        self.show_with(ctx, id, width, contents, |_| {});
    }

    /// Like [`Self::show`]. `progress` draws more about the running work, such as that a
    /// card waits for a touch.
    pub fn show_with(
        &mut self,
        ctx: &Context,
        id: &str,
        width: f32,
        contents: impl FnOnce(&mut Ui, &mut D) -> Action,
        progress: impl FnOnce(&mut Ui),
    ) {
        let Some(open) = &mut self.open else { return };
        self.was_drawn = true;
        let is_working = open.work.is_some();
        let is_new = std::mem::take(&mut open.is_new);
        if is_new {
            start_again(ctx, id);
        }
        let (dismissed, (action, goes_on)) = form_dialog(ctx, id, width, |ui| {
            let fields = |ui: &mut Ui| contents(ui, &mut open.contents);
            let action = ui.add_enabled_ui(!is_working, fields).inner;
            if let Some(problem) = &open.problem {
                let shown = announced_callout(ui, Tone::Error, problem);
                if is_new {
                    shown.scroll_to_me(None);
                }
            }
            let goes_on = is_working && {
                progress(ui);
                let row = ui.horizontal(|ui| {
                    working(ui, "Working");
                    ui.button("Continue in the background").clicked()
                });
                row.inner
            };
            (action, goes_on)
        });
        match action {
            Action::Run(work) => {
                open.problem = None;
                open.work = Some(work);
            }
            Action::Next => {
                open.problem = None;
                open.is_new = true;
                ctx.request_repaint();
            }
            Action::Close => self.close(),
            Action::None if dismissed || goes_on => self.close(),
            Action::None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::widgets::{buttons, text_field};
    use egui::accesskit::Live;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use std::sync::mpsc::{Sender, channel};

    type Answer = Result<String, String>;

    #[derive(Default)]
    struct Page {
        dialogs: Dialogs<String>,
        notices: Notices,
        /// Whether another page is open.
        is_away: bool,
        /// Lets the work end.
        running: Vec<Sender<Answer>>,
        refreshed: usize,
    }

    fn show(ui: &mut Ui, page: &mut Page) {
        if page.dialogs.collect(&mut page.notices) {
            page.refreshed += 1;
        }
        page.notices.show(ui);
        if page.is_away {
            return;
        }
        let running = &mut page.running;
        page.dialogs.show(ui.ctx(), "test", 300.0, |ui, name| {
            text_field(ui, "Name", name, "");
            match buttons(ui, "Save", true) {
                (true, _) => Action::Close,
                (_, true) => {
                    let (sender, answer) = channel();
                    running.push(sender);
                    let answer = move || answer.recv().unwrap_or(Ok(String::new()));
                    Action::Run(Task::action(ui.ctx(), answer))
                }
                _ => Action::None,
            }
        });
    }

    /// A page whose dialog has started its work.
    fn page() -> Harness<'static, Page> {
        let builder = Harness::builder()
            .with_size([700.0, 500.0])
            .with_context_setup(crate::gui::theme::install_fonts);
        let mut harness = builder.build_ui_state(show, Page::default());
        harness.state_mut().dialogs.open("anna".to_owned());
        harness.run_steps(3);
        harness.get_by_label("Save").click();
        harness.run_steps(3);
        harness
    }

    fn finish(harness: &mut Harness<'_, Page>, job: usize, answer: Answer) {
        let before = harness.state().refreshed;
        harness.state().running[job].send(answer).unwrap();
        for _ in 0..1000 {
            harness.run_steps(1);
            if harness.state().refreshed > before {
                harness.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the work did not end");
    }

    fn shows(harness: &Harness<'_, Page>, text: &str) -> bool {
        harness.query_by_label_contains(text).is_some()
    }

    #[test]
    fn dialog_stays_until_its_work_has_succeeded() {
        let mut harness = page();
        assert!(harness.state_mut().dialogs.current().is_some());
        assert!(harness.state().dialogs.is_working());
        // The same work cannot be started twice.
        harness.get_by_label("Save").click();
        harness.key_press(egui::Key::Enter);
        harness.run_steps(3);
        assert_eq!(harness.state().running.len(), 1);
        finish(&mut harness, 0, Ok("Saved.".to_owned()));
        assert!(harness.state_mut().dialogs.current().is_none());
        assert!(!harness.state().dialogs.is_working());
        let shown = harness.get_by_label("Saved.");
        assert_eq!(shown.accesskit_node().live(), Live::Polite);
    }

    #[test]
    fn dialog_with_a_failure_keeps_the_input_and_says_why() {
        let mut harness = page();
        finish(&mut harness, 0, Err("The disk is full.".to_owned()));
        let name = harness.state_mut().dialogs.current().cloned();
        assert_eq!(name.as_deref(), Some("anna"));
        // Once, in the dialog, where screen readers say it.
        let shown = harness.get_by_label("The disk is full.");
        assert_eq!(shown.accesskit_node().live(), Live::Assertive);
        harness.get_by_label("Save").click();
        harness.run_steps(3);
        assert!(!shows(&harness, "The disk is full."));
        assert_eq!(harness.state().running.len(), 2);
    }

    #[test]
    fn several_jobs_go_on_without_their_dialogs() {
        let mut harness = page();
        harness.get_by_label("Continue in the background").click();
        harness.run_steps(3);
        assert!(harness.state_mut().dialogs.current().is_none());
        harness.state_mut().dialogs.open("ben".to_owned());
        harness.run_steps(3);
        harness.get_by_label("Save").click();
        harness.run_steps(3);
        harness.key_press(egui::Key::Escape);
        harness.run_steps(3);
        assert_eq!(harness.state().running.len(), 2);
        finish(&mut harness, 1, Ok("Saved ben.".to_owned()));
        assert!(harness.state().dialogs.is_working());
        finish(&mut harness, 0, Err("Not anna.".to_owned()));
        assert!(!harness.state().dialogs.is_working());
        assert!(shows(&harness, "Saved ben.") && shows(&harness, "Not anna."));
    }

    #[test]
    fn failure_is_told_on_another_page_and_in_the_dialog() {
        let mut harness = page();
        harness.state_mut().is_away = true;
        harness.run_steps(3);
        finish(&mut harness, 0, Err("The disk is full.".to_owned()));
        assert!(shows(&harness, "The disk is full."));
        harness.state_mut().is_away = false;
        harness.run_steps(3);
        assert_eq!(harness.query_all_by_label("The disk is full.").count(), 2);
    }
}
