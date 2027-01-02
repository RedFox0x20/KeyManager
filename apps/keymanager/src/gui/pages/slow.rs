//! Work on files that can take long.

use super::Shared;
use super::parts::collect;
use crate::gui::widgets::working;
use crate::gui::worker::Task;
use anyhow::Result;
use egui::Ui;
use km_files::progress::Progress;
use std::time::Duration;

/// Work that shows how far it is, and can be stopped.
pub struct Slow<T> {
    task: Option<Task<Result<Option<T>>>>,
    progress: Progress,
    /// Whether it only reads something.
    is_check: bool,
}

impl<T> Default for Slow<T> {
    fn default() -> Self {
        Self {
            task: None,
            progress: Progress::default(),
            is_check: false,
        }
    }
}

impl<T: Send + 'static> Slow<T> {
    pub const fn is_running(&self) -> bool {
        self.task.is_some()
    }

    pub fn start(&mut self, ui: &Ui, work: impl FnOnce(&Progress) -> Result<T> + Send + 'static) {
        let work = self.prepare(work);
        self.is_check = false;
        self.task = Some(Task::action(ui.ctx(), work));
    }

    /// Like [`Self::start`], for work that only reads something.
    pub fn start_check(
        &mut self,
        ui: &Ui,
        work: impl FnOnce(&Progress) -> Result<T> + Send + 'static,
    ) {
        let work = self.prepare(work);
        self.is_check = true;
        self.task = Some(Task::spawn(ui.ctx(), work));
    }

    fn prepare<F>(&mut self, work: F) -> impl FnOnce() -> Result<Option<T>> + Send + use<T, F>
    where
        F: FnOnce(&Progress) -> Result<T> + Send + 'static,
    {
        self.progress = Progress::default();
        let progress = self.progress.clone();
        move || match work(&progress) {
            Err(_) if progress.is_cancelled() => Ok(None),
            result => result.map(Some),
        }
    }

    /// Forgets a check whose result nobody wants any more, and stops it.
    pub fn abandon(&mut self) {
        if self.is_check {
            self.progress.cancel();
            self.task = None;
        }
    }

    /// Returns the result once it is there. Errors go to the notices.
    pub fn collect(&mut self, shared: &mut Shared) -> Option<T> {
        let result = collect(&mut self.task, shared)?;
        if result.is_none() {
            shared.notices.success(if self.is_check {
                "Cancelled."
            } else {
                "Cancelled. Nothing was changed."
            });
        }
        result
    }

    /// Shows the progress next to the button that started the work.
    pub fn show(&self, ui: &mut Ui) {
        if !self.is_running() {
            return;
        }
        match self.progress.fraction() {
            Some(fraction) => {
                let bar = egui::ProgressBar::new(fraction).show_percentage();
                ui.add(bar.desired_width(200.0));
            }
            None => {
                working(ui, "Working");
            }
        }
        let stopping = self.progress.is_cancelled();
        if ui
            .add_enabled(!stopping, egui::Button::new("Cancel"))
            .clicked()
        {
            self.progress.cancel();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }

    /// Something that seems to be checked, for tests of what ends it.
    #[cfg(test)]
    pub fn pretend_check(&mut self) -> Progress {
        self.is_check = true;
        self.progress.clone()
    }
}
