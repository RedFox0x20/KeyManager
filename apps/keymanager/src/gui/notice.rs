//! Short messages in the corner of the window.

use super::widgets::icon_button;
use crate::messages::printable_lines;
use egui::{Align2, Id, RichText, Ui};
use egui_phosphor::regular as icon;
use std::time::{Duration, Instant};

/// Time a success message stays visible.
const SUCCESS_TIME: Duration = Duration::from_secs(5);

struct Notice {
    text: String,
    /// `None` for errors, which stay until the user closes them.
    expires: Option<Instant>,
}

#[derive(Default)]
pub struct Notices(Vec<Notice>);

impl Notices {
    pub fn success(&mut self, text: impl Into<String>) {
        self.0.push(Notice {
            text: printable_lines(&text.into()),
            expires: Some(Instant::now() + SUCCESS_TIME),
        });
    }

    pub fn error(&mut self, text: impl Into<String>) {
        self.0.push(Notice {
            text: printable_lines(&text.into()),
            expires: None,
        });
    }

    /// Shows a success message or an error.
    pub fn result(&mut self, result: Result<String, String>) {
        match result {
            Ok(text) => self.success(text),
            Err(text) => self.error(text),
        }
    }

    pub fn show(&mut self, ui: &Ui) {
        let now = Instant::now();
        self.0.retain(|n| n.expires.is_none_or(|time| time > now));
        if self.0.is_empty() {
            return;
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));
        let mut closed = None;
        egui::Area::new(Id::unique("notices"))
            .anchor(Align2::RIGHT_BOTTOM, [-16.0, -16.0])
            .order(egui::Order::Foreground)
            .show(ui.ctx(), |ui| {
                for (index, notice) in self.0.iter().enumerate() {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.horizontal(|ui| {
                            if notice.expires.is_some() {
                                ui.label(icon::CHECK_CIRCLE);
                            } else {
                                let color = ui.visuals().error_fg_color;
                                ui.label(RichText::new(icon::WARNING).color(color));
                            }
                            if icon_button(ui, icon::X, "Close message", true).clicked() {
                                closed = Some(index);
                            }
                            ui.add(egui::Label::new(&notice.text).wrap());
                        });
                    });
                }
            });
        if let Some(index) = closed {
            self.0.remove(index);
        }
    }
}
