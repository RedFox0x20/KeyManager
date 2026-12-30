//! Small building blocks shared by the pages.

use super::theme;
use super::worker::{Task, Work};
use egui::{CornerRadius, Frame, Margin, Response, RichText, Role, Stroke, Ui, WidgetInfo};
use egui_phosphor::regular as icon;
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
    let shown = ui.scope(|ui| {
        card_frame(ui, |ui| {
            card_title(ui, title);
            ui.add_space(4.0);
            contents(ui)
        })
    });
    keep_in_view(ui, title, shown.response.rect);
    shown.inner
}

/// Returns what is read in the background once it is there. Until then it shows
/// progress, and afterwards the error, or `failed` if the work broke off.
pub fn loaded<'a, T: Send + 'static>(
    ui: &mut Ui,
    task: &'a mut Task<Result<T, String>>,
    failed: &str,
) -> Option<&'a T> {
    task.poll();
    let error = match task {
        Task::Running(_) => {
            ui.spinner();
            return None;
        }
        Task::Done(Ok(value)) => return Some(value),
        Task::Done(Err(error)) => error.as_str(),
        Task::Failed => failed,
    };
    ui.colored_label(ui.visuals().error_fg_color, error);
    None
}

/// How long the page follows a card, in seconds: until everything above it is
/// loaded, which moves it.
const FOLLOWED: f64 = 0.6;

/// The card that an action is about, and until when the page follows it.
#[derive(Clone)]
struct Followed(&'static str, f64);

fn followed_id() -> egui::Id {
    egui::Id::unique("followed-card")
}

/// Scrolls to the card with this title, for actions that start further down on
/// a page.
pub fn scroll_to_card(ui: &Ui, title: &'static str) {
    let until = ui.input(|input| input.time) + FOLLOWED;
    ui.data_mut(|data| data.insert_temp(followed_id(), Followed(title, until)));
}

fn keep_in_view(ui: &Ui, title: &str, area: egui::Rect) {
    let Some(Followed(wanted, until)) = ui.data(|data| data.get_temp(followed_id())) else {
        return;
    };
    // The user decides from here on.
    let interrupted =
        ui.input(|input| input.pointer.any_down() || input.smooth_scroll_delta != egui::Vec2::ZERO);
    if interrupted || ui.input(|input| input.time) > until {
        ui.data_mut(|data| data.remove::<Followed>(followed_id()));
    } else if wanted == title {
        let at_once = egui::style::ScrollAnimation::none();
        ui.scroll_to_rect_animation(area, Some(egui::Align::Min), at_once);
        ui.ctx().request_repaint();
    }
}

/// A card that the user can hide. Returns whether they did.
pub fn hideable_card(ui: &mut Ui, title: &str, contents: impl FnOnce(&mut Ui)) -> bool {
    card_frame(ui, |ui| {
        let hide = ui.horizontal(|ui| {
            card_title(ui, title);
            let end = egui::Layout::right_to_left(egui::Align::Center);
            ui.with_layout(end, |ui| {
                icon_button(ui, icon::EYE_SLASH, &format!("Hide {title}"), true).clicked()
            })
            .inner
        });
        contents(ui);
        hide.inner
    })
}

fn card_title(ui: &mut Ui, title: &str) {
    ui.label(
        RichText::new(title)
            .family(theme::heading_family())
            .strong(),
    );
}

fn card_frame<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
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
        self.show_sized(ui, label, 260.0)
    }

    /// The same with a field of this width, or as wide as there is space.
    pub fn show_sized(&mut self, ui: &mut Ui, label: &str, width: f32) -> Response {
        let caption = ui.label(label);
        let field = egui::TextEdit::singleline(&mut *self.0)
            .password(true)
            .desired_width(width);
        secret_text(ui, field).labelled_by(caption.id)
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

/// Shows a field whose text is secret. Its undo history would keep every
/// version of the text, also when the field is gone, so there is none.
pub fn secret_text(ui: &mut Ui, field: egui::TextEdit<'_>) -> Response {
    let mut output = field.show(ui);
    output.state.clear_undoer();
    output.state.store(ui.ctx(), output.response.id);
    output.response.response.clone()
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

/// Button that shows only a symbol. The name appears when the pointer rests on
/// it, and is what screen readers say.
pub fn icon_button(ui: &mut Ui, symbol: &str, name: &str, enabled: bool) -> Response {
    let response = ui.add_enabled(enabled, egui::Button::new(symbol));
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, name));
    response.on_hover_text(name)
}

/// The text with a capital letter at the start, for errors that stand alone.
pub fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().map(char::to_uppercase);
    first.into_iter().flatten().chain(letters).collect()
}

/// Field that filters a list.
pub fn search_field(ui: &mut Ui, text: &mut String) -> Response {
    let field = egui::TextEdit::singleline(text)
        .prefix(icon::MAGNIFYING_GLASS)
        .hint_text("Search")
        .desired_width(260.0);
    let response = ui.add(field);
    name_for_screen_readers(&response, "Search");
    response
}

/// Names a control that has no label of its own on the screen.
pub fn name_for_screen_readers(response: &Response, name: &str) {
    let name = name.to_owned();
    response
        .ctx
        .accesskit_node_builder(response.id, |node| node.set_label(name));
}

/// Scrolls to the control that was just reached with the keyboard. Call this at
/// the end of the contents of a scroll area.
pub fn follow_focus(ui: &Ui) {
    let id = ui.scope_id().with("followed-focus");
    let by_keyboard = ui.memory(|memory| {
        let direction = memory.focused_via()?;
        (direction != egui::FocusDirection::None).then_some(memory.focused()?)
    });
    let last = ui.data(|data| data.get_temp::<egui::Id>(id));
    let Some(focused) = by_keyboard.filter(|focused| Some(*focused) != last) else {
        return;
    };
    let Some(control) = ui.ctx().read_response(focused) else {
        return;
    };
    let inside = ui.min_rect().x_range().contains(control.rect.center().x);
    if inside && control.layer_id == ui.layer_id() {
        ui.scroll_to_rect(control.rect.expand(12.0), None);
    }
    ui.data_mut(|data| data.insert_temp(id, focused));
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
            // In a low window, the buttons at the end must stay reachable.
            let height = (ctx.content_rect().height() - 44.0).max(120.0);
            egui::ScrollArea::vertical()
                .max_height(height)
                // Not only as high as the dialog was before.
                .min_scrolled_height(height)
                .show(ui, |ui| {
                    ui.set_width(width);
                    let result = contents(ui);
                    follow_focus(ui);
                    result
                })
                .inner
        });
    (response.should_close(), response.inner)
}

/// Shows how a text would change.
pub fn diff_lines(ui: &mut Ui, old: &str, new: &str) {
    let diff = similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .to_string();
    for line in diff.lines() {
        let text = RichText::new(line).monospace();
        ui.label(match line.as_bytes().first() {
            Some(b'+') => text.color(ui.visuals().hyperlink_color),
            Some(b'-') => text.color(ui.visuals().error_fg_color),
            _ => text.weak(),
        });
    }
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
