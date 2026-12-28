//! The small window in which the agent and `km-gpg` ask the user.

use super::theme;
use super::widgets::{SecretInput, buttons, primary_button};
use crate::prompt::{Prompt, duration, question};
use anyhow::{Result, anyhow, bail};
use egui::{RichText, Ui};
use km_core::settings::{Appearance, Settings};
use km_platform::paths::Paths;
use secrecy::{ExposeSecret, SecretString};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

/// Time after which no answer means no.
const PATIENCE: Duration = Duration::from_secs(120);

/// The answer to a [`Prompt`]. A refusal is `None`.
pub struct Answer(Option<SecretString>);

impl Answer {
    pub fn as_bytes(&self) -> &[u8] {
        self.0
            .as_ref()
            .map_or(&[], |text| text.expose_secret().as_bytes())
    }
}

/// Contents of the window.
pub struct Dialog {
    prompt: Prompt,
    appearance: Option<Appearance>,
    passphrase: SecretInput,
    focused: bool,
}

/// What the user decided.
enum Decision {
    Refused,
    Allowed(Option<SecretString>),
}

impl Dialog {
    pub fn new(prompt: Prompt, appearance: Appearance) -> Self {
        Self {
            prompt,
            appearance: Some(appearance),
            passphrase: SecretInput::default(),
            focused: false,
        }
    }

    fn contents(&mut self, ui: &mut Ui) -> Option<Decision> {
        if let Some(appearance) = self.appearance.take() {
            theme::apply(ui.ctx(), &appearance);
        }
        let mut decision = None;
        let frame = egui::Frame::central_panel(ui.style()).inner_margin(20);
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            decision = match &self.prompt {
                Prompt::Approve(request) => {
                    ui.heading("Allow the use of your key?");
                    ui.label(question(request));
                    ui.add_space(8.0);
                    ui.label(RichText::new(crate::messages::printable(&request.key)).strong());
                    let id = RichText::new(&request.fingerprint).monospace().weak();
                    ui.add(egui::Label::new(id).wrap());
                    ui.add_space(8.0);
                    let note = "Any program can choose its name. Refuse if you did not just start \
                                something that signs.";
                    ui.label(RichText::new(note).weak());
                    let allow = format!("Allow {}", duration(request));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        // No key press answers, since the window may appear
                        // while the user is typing.
                        if ui.button("Refuse").clicked() {
                            Some(Decision::Refused)
                        } else {
                            primary_button(ui, allow, true).then_some(Decision::Allowed(None))
                        }
                    })
                    .inner
                }
                Prompt::Passphrase(name) => {
                    ui.heading("Passphrase needed");
                    ui.label(format!("A signature with the key of {name} was requested."));
                    ui.add_space(8.0);
                    let field = self.passphrase.show(ui, "Passphrase");
                    if !self.focused {
                        field.request_focus();
                        self.focused = true;
                    }
                    let entered =
                        field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let ready = !self.passphrase.is_empty();
                    let (cancel, sign) = buttons(ui, "Sign", ready);
                    if cancel || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        Some(Decision::Refused)
                    } else {
                        ((sign || entered) && ready)
                            .then(|| Decision::Allowed(Some(self.passphrase.take())))
                    }
                }
            };
        });
        decision
    }
}

#[cfg(feature = "offscreen")]
impl super::offscreen::View for Dialog {
    fn draw(&mut self, ui: &mut Ui) {
        let _ = self.contents(ui);
    }
}

struct Window {
    dialog: Dialog,
    answer: Sender<Answer>,
    deadline: Instant,
}

impl eframe::App for Window {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let left = self.deadline.saturating_duration_since(Instant::now());
        ui.ctx().request_repaint_after(left);
        let decision = if left.is_zero() {
            Some(Decision::Refused)
        } else {
            self.dialog.contents(ui)
        };
        let Some(decision) = decision else { return };
        if let Decision::Allowed(secret) = decision {
            // Fails only when the window is closing already.
            let _ = self.answer.send(Answer(secret));
        }
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

/// Asks in a new window. Returns `None` when the user refuses, closes the
/// window or does not react.
pub fn run(paths: &Paths, prompt: Prompt) -> Result<Option<Answer>> {
    if !super::can_open_window() {
        bail!("no graphical display is available");
    }
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("keymanager-prompt")
            .with_title("Key Manager")
            .with_inner_size([460.0, 320.0])
            .with_always_on_top(),
        ..Default::default()
    };
    let (sender, answers) = channel();
    eframe::run_native(
        "keymanager-prompt",
        options,
        Box::new(move |cc| {
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(Window {
                dialog: Dialog::new(prompt, settings.appearance),
                answer: sender,
                deadline: Instant::now() + PATIENCE,
            }))
        }),
    )
    // The error is not `Send`, which `anyhow` needs.
    .map_err(|error| anyhow!("cannot open the window: {error}"))?;
    Ok(answers.try_recv().ok())
}
