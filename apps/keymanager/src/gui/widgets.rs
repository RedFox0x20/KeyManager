//! Small building blocks shared by the pages.

use super::theme;
use super::worker::Work;
use egui::{CornerRadius, Frame, Margin, Response, RichText, Stroke, Ui};
use km_core::algorithm::Strength;
use secrecy::SecretString;
use zeroize::Zeroizing;

/// Title and introduction at the top of a page.
pub fn page_header(ui: &mut Ui, title: &str, description: &str) {
    ui.heading(title);
    ui.label(RichText::new(description).weak());
    ui.add_space(8.0);
}

/// A framed group with a title.
pub fn card<R>(ui: &mut Ui, title: &str, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let visuals = ui.visuals();
    Frame::new()
        .fill(theme::card_fill(visuals))
        .stroke(Stroke::new(
            1.0,
            visuals.widgets.noninteractive.bg_stroke.color,
        ))
        .corner_radius(visuals.window_corner_radius)
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(title)
                    .family(theme::heading_family())
                    .strong(),
            );
            ui.add_space(4.0);
            contents(ui)
        })
        .inner
}

/// Shows how an algorithm stands up to quantum computers.
pub fn strength_badge(ui: &mut Ui, strength: Strength) -> Response {
    let (text, fill) = theme::strength_colors(strength, ui.visuals());
    let explanation = match strength {
        Strength::PostQuantum => "Uses only post-quantum algorithms.",
        Strength::Hybrid => {
            "Combines a post-quantum and a classical algorithm. An attacker must break both."
        }
        Strength::Classical => {
            "Secure today, but a large quantum computer could break it. Data recorded now could \
             be decrypted later."
        }
    };
    Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(strength.label()).small().color(text))
        })
        .inner
        .on_hover_text(explanation)
}

/// Text field for a passphrase.
///
/// The text is erased when it is taken or dropped. The toolkit handles
/// keystrokes in ordinary memory, so this limits copies but cannot rule them
/// out.
pub struct SecretInput(Zeroizing<String>);

impl Default for SecretInput {
    fn default() -> Self {
        // Growing the text would leave copies of it behind.
        Self(Zeroizing::new(String::with_capacity(4096)))
    }
}

impl SecretInput {
    pub fn show(&mut self, ui: &mut Ui, label: &str) -> Response {
        let caption = ui.label(label);
        let mut output = egui::TextEdit::singleline(&mut *self.0)
            .password(true)
            .desired_width(260.0)
            .show(ui);
        // Otherwise the undo history keeps every version of the passphrase.
        output.state.clear_undoer();
        output.state.store(ui.ctx(), output.response.id);
        output.response.response.clone().labelled_by(caption.id)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    /// Hands over the text and clears the field.
    pub fn take(&mut self) -> SecretString {
        SecretString::from(std::mem::take(self).0.as_str())
    }
}

/// Text field with a label that assistive technology can read.
pub fn text_field(ui: &mut Ui, label: &str, text: &mut String, hint: &'static str) -> Response {
    let caption = ui.label(label);
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(260.0),
    )
    .labelled_by(caption.id)
}

/// Button that starts the main action of a form.
pub fn primary_button(ui: &mut Ui, text: impl Into<String>, enabled: bool) -> bool {
    let fill = ui.visuals().selection.bg_fill;
    let color = theme::readable_on(fill);
    let button = egui::Button::new(RichText::new(text).color(color)).fill(fill);
    ui.add_enabled(enabled, button).clicked()
}

/// Shows a dialog above the window. Returns whether the user dismissed it by
/// pressing Escape or clicking outside, and the result of `contents`.
pub fn dialog<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    contents: impl FnOnce(&mut Ui) -> R,
) -> (bool, R) {
    let frame = Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20));
    let response = egui::Modal::new(egui::Id::unique(id))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width);
            contents(ui)
        });
    (response.should_close(), response.inner)
}

/// What the user did in a dialog.
pub enum Action {
    None,
    Close,
    Run(Work),
}

/// Cancel button and main button. Returns whether each was clicked.
pub fn buttons(ui: &mut Ui, label: &str, enabled: bool) -> (bool, bool) {
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        let cancel = ui.button("Cancel").clicked();
        (cancel, primary_button(ui, label, enabled))
    })
    .inner
}

/// Fields for the passphrase of a new key.
#[derive(Default)]
pub struct NewPassphrase {
    passphrase: SecretInput,
    repeat: SecretInput,
    unprotected: bool,
}

impl NewPassphrase {
    pub fn show(&mut self, ui: &mut Ui) {
        let text = "Store without a passphrase (less secure)";
        ui.checkbox(&mut self.unprotected, text);
        if !self.unprotected {
            self.passphrase.show(ui, "Passphrase");
            self.repeat.show(ui, "Repeat the passphrase");
        }
    }

    /// Explains why the passphrase cannot be used yet.
    pub fn problem(&self) -> Option<&'static str> {
        if self.unprotected {
            None
        } else if self.passphrase.is_empty() {
            Some("Enter a passphrase, or choose to store the key without one.")
        } else if !self.passphrase.matches(&self.repeat) {
            Some("The passphrases do not match.")
        } else {
            None
        }
    }

    /// Hands over the passphrase, or `None` for an unprotected key.
    pub fn take(&mut self) -> Option<SecretString> {
        (!self.unprotected).then(|| self.passphrase.take())
    }
}
