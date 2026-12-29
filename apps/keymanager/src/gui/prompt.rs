//! The small window in which the agent, `km-gpg` and `ssh-keygen` ask the user.

use super::theme;
use super::widgets::{SecretInput, buttons, primary_button};
use crate::messages::printable;
use crate::prompt::{Prompt, duration, question};
use anyhow::{Result, anyhow, bail};
use egui::{Pos2, RawInput, Rect, RichText, ScrollArea, Ui, Vec2, vec2};
use km_core::settings::{Appearance, Settings};
use km_hardware::card::tries;
use km_platform::paths::Paths;
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

/// Time after which no answer means no.
const PATIENCE: Duration = Duration::from_secs(120);

/// Width of the window with the default text size, and the least it ever has.
const WIDTH: f32 = 460.0;

/// Space around the contents, in points.
const MARGIN: i8 = 20;

/// Spare height. Lines are rounded to pixels, so they are slightly taller on
/// some screens than on others.
const SLACK: f32 = 8.0;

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

/// Asks for a passphrase or PIN. The labels are the title, the explanation, the
/// name of the field and the button.
fn ask_secret(
    ui: &mut Ui,
    input: &mut SecretInput,
    focused: &mut bool,
    [title, text, name, button]: [&str; 4],
) -> Option<Decision> {
    ui.heading(title);
    ui.label(text);
    ui.add_space(8.0);
    let field = input.show(ui, name);
    if !*focused {
        field.request_focus();
        *focused = true;
    }
    let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let ready = !input.is_empty();
    let (cancel, go_on) = buttons(ui, button, ready);
    if cancel || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        Some(Decision::Refused)
    } else {
        ((go_on || entered) && ready).then(|| Decision::Allowed(Some(input.take())))
    }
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

    /// Size of the window that shows all of this prompt.
    ///
    /// The window cannot be resized, so nothing may be cut off, whatever the
    /// text and its size are.
    pub fn size(prompt: &Prompt, appearance: &Appearance) -> Vec2 {
        let scale = appearance.font_size / Appearance::default().font_size;
        let width = (WIDTH * scale.max(1.0)).round();
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        let mut dialog = Self::new(prompt.clone(), appearance.clone());
        let height = dialog.measure(&ctx, vec2(width, 10_000.0));
        vec2(width, (height + 2.0 * f32::from(MARGIN) + SLACK).ceil())
    }

    /// Height of the contents in a window of this size, without opening one.
    fn measure(&mut self, ctx: &egui::Context, window: Vec2) -> f32 {
        let mut height = 0.0;
        // The appearance takes effect in the second pass.
        for _ in 0..2 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, window)),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| height = self.contents(ui).1);
            // Nothing is drawn. Without this, egui complains in debug builds.
            output.textures_delta.clear();
        }
        height
    }

    /// Fills the window. Returns the decision and the height of the contents.
    fn contents(&mut self, ui: &mut Ui) -> (Option<Decision>, f32) {
        if let Some(appearance) = self.appearance.take() {
            theme::apply(ui.ctx(), &appearance);
        }
        let frame = egui::Frame::central_panel(ui.style()).inner_margin(MARGIN);
        let panel = egui::CentralPanel::default().frame(frame);
        // Scrolls only on a screen that is smaller than the window should be.
        let area = ScrollArea::vertical().auto_shrink(false);
        let output = panel.show(ui, |ui| area.show(ui, |ui| self.question(ui)));
        (output.inner.inner, output.inner.content_size.y)
    }

    fn question(&mut self, ui: &mut Ui) -> Option<Decision> {
        match &self.prompt {
            Prompt::Approve(request) => {
                ui.heading("Allow the use of your key?");
                ui.label(question(request));
                ui.add_space(8.0);
                ui.label(RichText::new(printable(&request.key)).strong());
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
                let text = format!("A signature with the key of {name} was requested.");
                let field = &mut self.passphrase;
                let labels = ["Passphrase needed", &text, "Passphrase", "Sign"];
                ask_secret(ui, field, &mut self.focused, labels)
            }
            Prompt::CardPin { key, card } => {
                let text = format!(
                    "The key of {key} is on the card {}. {}.",
                    printable(&card.name),
                    tries(card.tries)
                );
                let field = &mut self.passphrase;
                let labels = ["PIN needed", &text, "PIN", "Continue"];
                ask_secret(ui, field, &mut self.focused, labels)
            }
            Prompt::Unlock { request, wrong } => {
                let key = printable(&request.key);
                let (title, name, needs) = match &request.card {
                    Some(card) => {
                        let (card, left) = (printable(&card.name), tries(card.tries));
                        let needs =
                            format!("the PIN of the card {card} with the key of {key}. {left}");
                        ("Unlock your card?", "PIN", needs)
                    }
                    None => {
                        let needs = format!("the passphrase of {key}");
                        ("Unlock your key?", "Passphrase", needs)
                    }
                };
                let mut text = format!("{} The agent needs {needs}.", question(request));
                if *wrong && request.card.is_some() {
                    text.insert_str(0, "That was not the right PIN. ");
                } else if *wrong {
                    text.insert_str(0, "That was not the right passphrase. ");
                }
                let field = &mut self.passphrase;
                ask_secret(ui, field, &mut self.focused, [title, &text, name, "Unlock"])
            }
            Prompt::Pin(question) => {
                let labels = ["PIN of the security key", question, "PIN", "Continue"];
                let decision = ask_secret(ui, &mut self.passphrase, &mut self.focused, labels);
                ui.add_space(8.0);
                let note = "After 8 wrong PINs in total, a security key blocks itself.";
                ui.label(RichText::new(note).weak());
                decision
            }
            Prompt::Touch(_) | Prompt::TouchCard(_) => {
                if let Prompt::Touch(question) = &self.prompt {
                    ui.heading("Touch your security key");
                    ui.label(question);
                } else if let Prompt::TouchCard(key) = &self.prompt {
                    ui.heading("Touch your card");
                    ui.label(format!("The card with the key of {key} waits for a touch."));
                }
                ui.add_space(8.0);
                let note = "This window closes by itself after the touch.";
                ui.label(RichText::new(note).weak());
                ui.add_space(8.0);
                ui.button("Close").clicked().then_some(Decision::Refused)
            }
        }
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
    fn persist_egui_memory(&self) -> bool {
        false
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let left = self.deadline.saturating_duration_since(Instant::now());
        ui.ctx().request_repaint_after(left);
        let decision = if left.is_zero() {
            Some(Decision::Refused)
        } else {
            self.dialog.contents(ui).0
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
    let settings = Settings::load(paths).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("keymanager-prompt")
            .with_title("Key Manager")
            .with_inner_size(Dialog::size(&prompt, &settings.appearance))
            // Tiling window managers let such windows float in the centre.
            .with_resizable(false)
            .with_maximize_button(false)
            .with_minimize_button(false)
            .with_window_type(egui::X11WindowType::Dialog)
            .with_always_on_top(),
        // On Linux the window manager does this. Wayland leaves no choice, and
        // on X11 eframe would ignore where the primary monitor is.
        centered: !cfg!(target_os = "linux"),
        // Otherwise the size of an earlier window replaces ours. Without a path
        // eframe chooses one, and an empty path is never read or written.
        persist_window: false,
        persistence_path: Some(PathBuf::new()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use km_agent::policy::{CardPin, Purpose, Request};
    use km_core::settings::Density;

    fn request(key: &str) -> Request {
        Request {
            key: key.to_owned(),
            fingerprint: format!("SHA256:{}", "W".repeat(43)),
            purpose: Purpose::Login("somebody".to_owned()),
            host: None,
            program: Some("ssh".to_owned()),
            forwarded: true,
            remember: Some(Duration::from_secs(3600)),
            card: None,
        }
    }

    fn approval(key: &str) -> Prompt {
        Prompt::Approve(request(key))
    }

    fn prompts() -> [Prompt; 8] {
        let question = "Confirm user presence for key ED25519-SK SHA256:".to_owned();
        let key = "somebody@example.org".to_owned();
        let card = CardPin {
            name: "0006:12345678".to_owned(),
            tries: 2,
        };
        let on_card = Request {
            card: Some(card.clone()),
            ..request(&key)
        };
        [
            Prompt::Unlock {
                request: on_card,
                wrong: true,
            },
            Prompt::TouchCard(key.clone()),
            Prompt::CardPin { key, card },
            approval("somebody@example.org"),
            Prompt::Passphrase("somebody@example.org".to_owned()),
            Prompt::Unlock {
                request: request("somebody@example.org"),
                wrong: true,
            },
            Prompt::Pin(question.clone()),
            Prompt::Touch(question),
        ]
    }

    /// Height of the contents in a window of this size and scale.
    fn height_in_window(prompt: &Prompt, appearance: &Appearance, size: Vec2, scale: f32) -> f32 {
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        ctx.set_pixels_per_point(scale);
        Dialog::new(prompt.clone(), appearance.clone()).measure(&ctx, size)
    }

    #[test]
    fn every_prompt_fits_its_window() {
        for prompt in prompts() {
            for font_size in [10.0, 14.0, 24.0] {
                for density in [Density::Comfortable, Density::Compact] {
                    let appearance = Appearance {
                        font_size,
                        density,
                        ..Appearance::default()
                    };
                    let size = Dialog::size(&prompt, &appearance);
                    let space = size.y - 2.0 * f32::from(MARGIN);
                    for scale in [1.0, 1.2, 1.25, 1.5, 1.6, 1.75, 2.0] {
                        let height = height_in_window(&prompt, &appearance, size, scale);
                        assert!(
                            height <= space,
                            "{height} > {space}: {prompt:?}, {font_size}, {density:?}, {scale}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn long_name_makes_the_window_taller_but_not_wider() {
        let appearance = Appearance::default();
        let short = Dialog::size(&approval("key"), &appearance);
        let long = Dialog::size(&approval(&"key".repeat(100)), &appearance);
        assert_eq!(long.x, short.x);
        assert!(long.y > short.y);
    }
}
