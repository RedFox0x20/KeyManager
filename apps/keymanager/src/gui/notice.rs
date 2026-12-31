//! Short messages in the corner of the window.

use super::accessible::announce;
use super::widgets::icon_button;
use crate::messages::printable_lines;
use egui::{Align2, Id, RichText, Ui};
use egui_phosphor::regular as icon;
use std::time::{Duration, Instant};

/// Time that a success message with this text stays visible: enough to notice
/// it, and to read a long one, such as a note that names a file.
fn reading_time(text: &str) -> Duration {
    const NOTICING: Duration = Duration::from_secs(5);
    const FOR_EACH_CHARACTER: Duration = Duration::from_millis(80);
    let characters = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
    NOTICING + FOR_EACH_CHARACTER.saturating_mul(characters)
}

struct Notice {
    text: String,
    /// `None` for errors, which stay until the user closes them.
    expires: Option<Instant>,
}

#[derive(Default)]
pub struct Notices(Vec<Notice>);

impl Notices {
    pub fn success(&mut self, text: impl Into<String>) {
        let text = printable_lines(&text.into());
        self.0.push(Notice {
            expires: Some(Instant::now() + reading_time(&text)),
            text,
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
                            let text = ui.add(egui::Label::new(&notice.text).wrap());
                            announce(&text, notice.expires.is_none());
                        });
                    });
                }
            });
        if let Some(index) = closed {
            self.0.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::reading_time;

    #[test]
    fn long_messages_stay_longer() {
        assert!(reading_time("Copied.").as_secs() < 7);
        assert!(reading_time(&"word ".repeat(50)).as_secs() >= 20);
    }
}
