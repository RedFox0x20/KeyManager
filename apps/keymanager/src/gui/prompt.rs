//! The small window in which the agent, `km-gpg` and `ssh-keygen` ask the user.

use super::theme;
use super::widgets::{SecretInput, buttons, primary_button};
use crate::prompt::{FINGERPRINT, Prompt, Subject, Wording};
use anyhow::{Result, anyhow, bail};
use egui::{FontId, Pos2, RawInput, Rect, RichText, ScrollArea, TextStyle, Ui, Vec2, vec2};
use egui_phosphor::regular as icon;
use km_core::settings::{Appearance, Settings};
use km_platform::paths::Paths;
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

/// Time after which no answer means no.
const PATIENCE: Duration = Duration::from_secs(120);

/// Width of the window with the default text size, and the least it ever has. A
/// fingerprint fits in one line.
const WIDTH: f32 = 540.0;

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
}

/// What the user decided.
pub enum Reply {
    Refused,
    Answered(Answer),
}

/// The kind of question, coloured to be recognised at first glance.
fn badge(ui: &mut Ui, subject: Subject) {
    let symbol = match subject {
        Subject::Ssh => icon::TERMINAL_WINDOW,
        Subject::OpenPgp => icon::ENVELOPE_SIMPLE,
        Subject::Certificate => icon::CERTIFICATE,
        Subject::Card => icon::CREDIT_CARD,
        Subject::SecurityKey => icon::USB,
    };
    let fill = ui.visuals().selection.bg_fill;
    let color = theme::readable_on(fill);
    let size = ui.style().text_styles[&TextStyle::Body].size;
    let text = |text: &str| {
        let font = FontId::new(size, theme::heading_family());
        RichText::new(text).font(font).color(color)
    };
    egui::Frame::new()
        .fill(fill)
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(text(symbol));
                ui.label(text(subject.badge()));
            });
        });
}

/// Two columns: names, and values that take as many lines as they need.
fn facts(ui: &mut Ui, facts: &[(&'static str, String)]) {
    let font = TextStyle::Body.resolve(ui.style());
    let color = ui.visuals().weak_text_color();
    let names: Vec<_> = facts
        .iter()
        .map(|(name, _)| {
            let name = (*name).to_owned();
            ui.painter().layout_no_wrap(name, font.clone(), color)
        })
        .collect();
    let width = names.iter().map(|name| name.size().x).fold(0.0, f32::max);
    ui.spacing_mut().item_spacing.y = 6.0;
    for (name, (kind, value)) in names.into_iter().zip(facts) {
        ui.horizontal_top(|ui| {
            // Otherwise, each line is as high as a button.
            ui.spacing_mut().interact_size.y = 0.0;
            let gap = width - name.size().x;
            ui.label(name);
            ui.add_space(gap);
            let mut value = RichText::new(value);
            if *kind == FINGERPRINT {
                value = value.monospace().small();
            }
            ui.add(egui::Label::new(value).wrap());
        });
    }
}

/// What the question is about, up to where the user answers.
fn introduction(ui: &mut Ui, words: &Wording) {
    ui.horizontal(|ui| {
        badge(ui, words.subject);
        ui.add(egui::Label::new(RichText::new(&words.title).heading()).wrap());
    });
    let size = ui.style().text_styles[&TextStyle::Body].size * 1.15;
    let action = RichText::new(&words.action).family(theme::heading_family());
    ui.label(action.size(size));
    if !words.facts.is_empty() {
        ui.add_space(4.0);
        // Keeps the narrow lines from affecting what follows.
        ui.scope(|ui| facts(ui, &words.facts));
    }
    if let Some(warning) = &words.warning {
        ui.colored_label(ui.visuals().warn_fg_color, warning);
    }
}

/// Whether the window just began to receive what the user types.
fn is_window_entered(input: &egui::InputState) -> bool {
    let entered = |event: &egui::Event| matches!(event, egui::Event::WindowFocused(true));
    input.events.iter().any(entered)
}

/// Asks for a passphrase or PIN.
fn ask_secret(ui: &mut Ui, input: &mut SecretInput, words: &Wording) -> Option<Reply> {
    introduction(ui, words);
    ui.add_space(4.0);
    if let Some(mistake) = words.mistake {
        let color = ui.visuals().error_fg_color;
        let text = format!("{}  {mistake}", icon::WARNING_CIRCLE);
        ui.label(
            RichText::new(text)
                .color(color)
                .text_style(theme::item_style()),
        );
    }
    let field = input.show_sized(ui, &words.field, f32::INFINITY);
    let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    // There is only one thing to type, so the field is always ready for it: also
    // after a click beside it, and when the user comes back to the window. The Tab
    // key still reaches the buttons.
    let is_nothing_focused = ui.memory(|memory| memory.focused().is_none());
    if is_nothing_focused || ui.input(is_window_entered) {
        field.request_focus();
    }
    if let Some(note) = words.note {
        ui.label(RichText::new(note).weak());
    }
    let ready = !input.is_empty();
    let (cancel, go_on) = buttons(ui, &words.button, ready);
    if cancel || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        Some(Reply::Refused)
    } else {
        ((go_on || entered) && ready).then(|| Reply::Answered(Answer(Some(input.take()))))
    }
}

/// Asks whether a key may be used.
fn ask_approval(ui: &mut Ui, words: &Wording) -> Option<Reply> {
    introduction(ui, words);
    if let Some(note) = words.note {
        ui.label(RichText::new(note).weak());
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        // No key press answers, since the window may appear while the user is
        // typing.
        if ui.button("Refuse").clicked() {
            Some(Reply::Refused)
        } else {
            primary_button(ui, &words.button, true).then_some(Reply::Answered(Answer(None)))
        }
    })
    .inner
}

/// Tells the user to touch a device.
fn ask_touch(ui: &mut Ui, words: &Wording) -> Option<Reply> {
    introduction(ui, words);
    if let Some(note) = words.note {
        ui.label(RichText::new(note).weak());
    }
    ui.add_space(8.0);
    ui.button(&words.button).clicked().then_some(Reply::Refused)
}

impl Dialog {
    pub fn new(prompt: Prompt, appearance: Appearance) -> Self {
        Self {
            prompt,
            appearance: Some(appearance),
            passphrase: SecretInput::default(),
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
    fn contents(&mut self, ui: &mut Ui) -> (Option<Reply>, f32) {
        if let Some(appearance) = self.appearance.take() {
            theme::apply(ui.ctx(), &appearance);
        }
        let frame = egui::Frame::central_panel(ui.style()).inner_margin(MARGIN);
        let panel = egui::CentralPanel::default().frame(frame);
        // Scrolls only on a screen that is smaller than the window should be.
        let area = ScrollArea::vertical().auto_shrink(false);
        let output = panel.show(ui, |ui| area.show(ui, |ui| self.ask(ui)));
        (output.inner.inner, output.inner.content_size.y)
    }

    /// Shows the question as a part of something else, and returns the answer once the
    /// user gives it.
    pub fn ask(&mut self, ui: &mut Ui) -> Option<Reply> {
        let words = self.prompt.wording();
        match &self.prompt {
            Prompt::Approve(_) | Prompt::ServerKey(_) | Prompt::Commands(_) => {
                ask_approval(ui, &words)
            }
            Prompt::Touch(_) | Prompt::TouchCard(_) => ask_touch(ui, &words),
            Prompt::Passphrase(_)
            | Prompt::CardPin { .. }
            | Prompt::Unlock { .. }
            | Prompt::LoginTest(_)
            | Prompt::Server(_)
            | Prompt::Pin(_) => ask_secret(ui, &mut self.passphrase, &words),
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
            Some(Reply::Refused)
        } else {
            self.dialog.contents(ui).0
        };
        let Some(decision) = decision else { return };
        if let Reply::Answered(answer) = decision {
            // Fails only when the window is closing already.
            let _ = self.answer.send(answer);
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
    // Task bars and window lists show only this.
    let title = format!("{} - Key Manager", prompt.wording().title);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("keymanager-prompt")
            .with_title(title)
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
    use crate::prompt::KeyUse;
    use egui::Event;
    use km_agent::policy::{CardPin, KeyKind, Purpose, Request};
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
            kind: Some(KeyKind::Ssh),
            file: Some("/home/somebody/.ssh/id_work".to_owned()),
            sha1: true,
        }
    }

    fn approval(key: &str) -> Prompt {
        Prompt::Approve(request(key))
    }

    fn prompts() -> [Prompt; 12] {
        let question = "Confirm user presence for key ED25519-SK SHA256:".to_owned();
        let key = "somebody@example.org".to_owned();
        let card = CardPin {
            name: "0006:12345678".to_owned(),
            tries: 2,
        };
        let key_use = |subject| KeyUse {
            subject,
            name: key.clone(),
            fingerprint: "A".repeat(40),
            purpose: Purpose::OpenPgp,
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
            Prompt::CardPin {
                key: key_use(Subject::Card),
                card,
            },
            approval("somebody@example.org"),
            Prompt::Passphrase(key_use(Subject::OpenPgp)),
            Prompt::Unlock {
                request: request("somebody@example.org"),
                wrong: true,
            },
            Prompt::LoginTest(crate::prompt::LoginTest {
                host: key.clone(),
                file: key.clone(),
                wrong: true,
                sets_up: false,
            }),
            Prompt::ServerKey(crate::prompt::ServerKey {
                host: "server.example.org (2001:db8::1)".to_owned(),
                fingerprint: format!("SHA256:{}", "W".repeat(43)),
                more: "x".repeat(200),
            }),
            Prompt::Server(crate::prompt::ServerQuestion {
                question: "x".repeat(200),
                again: true,
            }),
            Prompt::Commands(key.clone()),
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

    /// Whether the field for the passphrase receives what is typed after these
    /// events, which come in one frame each.
    fn is_typed_into_the_field(events: Vec<Event>) -> bool {
        let prompt = unlocking();
        let appearance = Appearance::default();
        let size = Dialog::size(&prompt, &appearance);
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        let mut dialog = Dialog::new(prompt, appearance);
        let typed = Event::Text("secret".to_owned());
        let frames = [vec![], vec![]].into_iter();
        let frames = frames.chain(events.into_iter().map(|event| vec![event]));
        for events in frames.chain([vec![], vec![typed]]) {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                dialog.contents(ui);
            });
            output.textures_delta.clear();
        }
        !dialog.passphrase.is_empty()
    }

    fn unlocking() -> Prompt {
        Prompt::Unlock {
            request: request("somebody@example.org"),
            wrong: false,
        }
    }

    fn press_tab() -> Event {
        Event::Key {
            key: egui::Key::Tab,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn field_is_ready_at_once() {
        assert!(is_typed_into_the_field(vec![]));
    }

    #[test]
    fn field_stays_ready_after_a_click_beside_it() {
        // In the margin, where nothing is.
        let pos = Pos2::new(5.0, 5.0);
        let button = |pressed| Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let click = vec![Event::PointerMoved(pos), button(true), button(false)];
        assert!(is_typed_into_the_field(click));
    }

    #[test]
    fn field_is_ready_when_the_user_comes_back_to_the_window() {
        // Otherwise, the button keeps the focus.
        assert!(!is_typed_into_the_field(vec![press_tab()]));
        let back = vec![
            press_tab(),
            Event::WindowFocused(false),
            Event::WindowFocused(true),
        ];
        assert!(is_typed_into_the_field(back));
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
