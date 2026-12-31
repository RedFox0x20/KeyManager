//! Small building blocks shared by the pages.

use super::clipboard::copy_secret;
use super::theme::{self, Tone};
use super::worker::{Task, Work};
use egui::{
    CornerRadius, Frame, Margin, OutputCommand, Response, RichText, Role, Stroke, Ui, WidgetInfo,
};
use egui_phosphor::regular as icon;
use km_core::algorithm::Strength;
use secrecy::SecretString;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use zeroize::Zeroizing;

/// Title and introduction at the top of a page.
pub fn page_header(ui: &mut Ui, title: &str, text: &str) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.heading(title);
        if !text.is_empty() {
            description(ui, text);
        }
    });
    ui.add_space(4.0);
}

/// Title of an entry, or of a part of a card, as text for other widgets.
pub fn item_text(text: impl Into<String>) -> RichText {
    RichText::new(text).text_style(theme::item_style())
}

/// Title of an entry, or of a part of a card.
pub fn item_title(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(item_text(text))
}

/// Explanation or hint, which nobody has to read to use the page.
pub fn description(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(description_text(text))
}

/// Text that explains something, or says what matters less.
pub fn description_text(text: impl Into<String>) -> RichText {
    let text = RichText::new(text).text_style(theme::description_style());
    text.weak()
}

/// An algorithm in a list, marked if there is a warning about it.
pub fn algorithm_label(label: &str, warning: Option<&str>) -> String {
    if warning.is_some() {
        format!("{label} (not supported here)")
    } else {
        label.to_owned()
    }
}

/// Says why the programs of this computer cannot use the selected algorithm.
pub fn algorithm_warning(ui: &mut Ui, warning: Option<&str>) {
    if let Some(warning) = warning {
        callout(ui, Tone::Warning, warning);
    }
}

/// Space between two sections, in addition to the usual one.
pub fn section_gap(ui: &mut Ui) {
    ui.add_space(ui.spacing().item_spacing.y * 0.66);
}

/// A message that stands out, such as a problem and what to do about it.
pub fn callout(ui: &mut Ui, tone: Tone, text: &str) {
    let (color, fill) = theme::tone_colors(tone, ui.visuals());
    let symbol = match tone {
        Tone::Neutral | Tone::Info => icon::INFO,
        Tone::Good => icon::CHECK_CIRCLE,
        Tone::Warning => icon::WARNING,
        Tone::Error => icon::WARNING_CIRCLE,
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.4)))
        .corner_radius(ui.visuals().widgets.inactive.corner_radius)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.label(RichText::new(symbol).color(color));
                ui.add(egui::Label::new(text).wrap());
            });
        });
}

/// Draws parts beside each other, as many as fit when each one gets at least
/// this width. The others follow below.
pub fn columns(ui: &mut Ui, count: usize, min_width: f32, mut part: impl FnMut(&mut Ui, usize)) {
    let gap = ui.spacing().item_spacing.x;
    let fits = |columns: usize| {
        // Never more than a few columns, which an `f32` holds exactly.
        #[expect(clippy::cast_precision_loss, reason = "small numbers")]
        let columns = columns as f32;
        columns * min_width + (columns - 1.0) * gap <= ui.available_width()
    };
    let number = (1..=count).rev().find(|&n| fits(n)).unwrap_or(1);
    if number == 1 {
        for index in 0..count {
            if index > 0 {
                section_gap(ui);
            }
            part(ui, index);
        }
        return;
    }
    ui.columns(number, |columns| {
        for index in 0..count {
            // The usual layout of columns would stretch every button.
            let column = &mut columns[index % number];
            column.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                if index >= number {
                    section_gap(ui);
                }
                part(ui, index);
            });
        }
    });
}

/// Widest that a field gets, however much space there is.
const WIDEST_FIELD: f32 = 480.0;

/// Width for a field that uses the space of its column.
pub fn field_width(ui: &Ui) -> f32 {
    ui.available_width().min(WIDEST_FIELD)
}

/// A control below its label, close enough to belong together.
pub fn labelled(ui: &mut Ui, label: &str, control: impl FnOnce(&mut Ui) -> Response) -> Response {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        let caption = ui.label(label);
        control(ui).labelled_by(caption.id)
    })
    .inner
}

/// A framed group with a title.
pub fn card<R>(ui: &mut Ui, title: &str, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let shown = ui.scope(|ui| {
        card_frame(ui, |ui| {
            section_title(ui, title);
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
    callout(ui, Tone::Error, error);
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
            section_title(ui, title);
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

/// Title of a card or a pane.
pub fn section_title(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).text_style(theme::section_style()));
}

pub fn card_frame<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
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

/// How an algorithm stands up to quantum computers.
pub const fn explain_strength(strength: Strength) -> &'static str {
    match strength {
        Strength::PostQuantum => "Uses only post-quantum algorithms.",
        Strength::Hybrid => {
            "Combines a post-quantum and a classical algorithm. An attacker must break both."
        }
        Strength::Classical => {
            "Secure today, but a large quantum computer could break it. Data recorded now could \
             be decrypted later."
        }
    }
}

/// A few words on a coloured background.
pub fn badge(ui: &mut Ui, tone: Tone, text: &str) -> Response {
    let (color, fill) = theme::tone_colors(tone, ui.visuals());
    let font = egui::TextStyle::Small.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    // Drawn here, because a frame would be as high as the buttons beside it.
    let margin = egui::vec2(8.0, 3.0);
    let size = galley.size() + 2.0 * margin;
    let (area, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().rect_filled(area, CornerRadius::same(10), fill);
    ui.painter().galley(area.min + margin, galley, color);
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, text));
    response
}

/// Shows how an algorithm stands up to quantum computers.
pub fn strength_badge(ui: &mut Ui, strength: Strength) -> Response {
    badge(ui, strength.into(), strength.label()).on_hover_text(explain_strength(strength))
}

/// What is typed in the field for a secret.
type Secret = Mutex<Zeroizing<String>>;

/// The fields for secrets that this window has shown.
#[derive(Clone, Default)]
struct SecretFields(Arc<Mutex<Vec<Weak<Secret>>>>);

impl SecretFields {
    fn of(ctx: &egui::Context) -> Self {
        let id = egui::Id::unique("fields for secrets");
        ctx.data_mut(|data| data.get_temp_mut_or_default::<Self>(id).clone())
    }

    fn add(&self, secret: &Arc<Secret>) {
        let secret = Arc::downgrade(secret);
        let mut fields = lock(&self.0);
        if !fields.iter().any(|field| field.ptr_eq(&secret)) {
            fields.retain(|field| field.strong_count() > 0);
            fields.push(secret);
        }
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    // Texts and lists are in order at any time, so a panic elsewhere does not matter.
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Erases what the user typed in every [`SecretInput`] of this window. Everything else
/// stays: other texts, choices, results and running work.
///
/// The window does this when the user goes to another page. Pages have nothing to do for
/// it, as long as passphrases, passwords and PINs are typed in a [`SecretInput`].
///
/// ```ignore
/// forget_secrets(ui.ctx());
/// ```
pub fn forget_secrets(ctx: &egui::Context) {
    let fields = std::mem::take(&mut *lock(&SecretFields::of(ctx).0));
    for secret in fields.iter().filter_map(Weak::upgrade) {
        *lock(&secret) = no_secret();
    }
}

fn no_secret() -> Zeroizing<String> {
    // Growing the text would leave copies of it behind.
    Zeroizing::new(String::with_capacity(4096))
}

/// Text field for a passphrase, password or PIN.
///
/// The text is erased when it is taken or dropped, and when the user goes to another page,
/// see [`forget_secrets`]. The toolkit handles keystrokes in ordinary memory, so this
/// limits copies but cannot rule them out.
pub struct SecretInput(Arc<Secret>);

impl Default for SecretInput {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(no_secret())))
    }
}

impl SecretInput {
    pub fn show(&mut self, ui: &mut Ui, label: &str) -> Response {
        let width = field_width(ui);
        self.show_sized(ui, label, width)
    }

    /// The same with a field of this width, or as wide as there is space.
    pub fn show_sized(&mut self, ui: &mut Ui, label: &str, width: f32) -> Response {
        SecretFields::of(ui.ctx()).add(&self.0);
        let mut secret = lock(&self.0);
        labelled(ui, label, |ui| {
            let field = egui::TextEdit::singleline(&mut **secret)
                .password(true)
                .desired_width(width);
            secret_text(ui, field)
        })
    }

    /// A field in which somebody typed this.
    #[cfg(test)]
    pub fn typed(text: &str) -> Self {
        let input = Self::default();
        lock(&input.0).push_str(text);
        input
    }

    pub fn is_empty(&self) -> bool {
        lock(&self.0).is_empty()
    }

    pub fn matches(&self, other: &Self) -> bool {
        // The same field cannot be locked twice.
        Arc::ptr_eq(&self.0, &other.0) || *lock(&self.0) == *lock(&other.0)
    }

    /// Hands over the text and clears the field.
    pub fn take(&mut self) -> SecretString {
        SecretString::from(lock(&std::mem::take(self).0).as_str())
    }
}

/// Shows a field whose text is secret. Its undo history would keep every
/// version of the text, also when the field is gone, so there is none. What the user
/// copies from it is copied as a secret, and selecting a part does not copy it, as it
/// would do elsewhere on Linux.
pub fn secret_text(ui: &mut Ui, field: egui::TextEdit<'_>) -> Response {
    let before = ui.output(|output| output.commands.len());
    let mut output = field.show(ui);
    let new = ui.output_mut(|output| {
        let before = before.min(output.commands.len());
        output.commands.split_off(before)
    });
    for command in new {
        match command {
            OutputCommand::CopyText(text) => copy_secret(ui.ctx(), &Zeroizing::new(text)),
            OutputCommand::TextSelectionSettled(text) => drop(Zeroizing::new(text)),
            other => ui.ctx().send_cmd(other),
        }
    }
    output.state.clear_undoer();
    output.state.store(ui.ctx(), output.response.id);
    output.response.response.clone()
}

/// Text field with a label that assistive technology can read.
pub fn text_field(ui: &mut Ui, label: &str, text: &mut String, hint: &'static str) -> Response {
    let width = field_width(ui);
    let field = egui::TextEdit::singleline(text)
        .hint_text(hint)
        .desired_width(width);
    labelled(ui, label, |ui| ui.add(field))
}

/// Button with a symbol before its text.
pub fn symbol_button(ui: &mut Ui, enabled: bool, symbol: &str, text: &str) -> Response {
    ui.add_enabled(enabled, egui::Button::new(format!("{symbol}  {text}")))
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
        let text = "No passphrase (less secure)";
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

    /// Hands over the passphrase, or `None` for an unprotected key. Both fields are
    /// empty afterwards.
    pub fn take(&mut self) -> Option<SecretString> {
        self.repeat = SecretInput::default();
        let passphrase = self.passphrase.take();
        (!self.unprotected).then_some(passphrase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn forgotten_secrets_are_erased_and_new_ones_can_be_typed() {
        let field = (SecretInput::typed("secret"), String::from("text"));
        let mut harness = egui_kittest::Harness::new_ui_state(
            |ui, (secret, text): &mut (SecretInput, String)| {
                secret.show(ui, "Passphrase");
                text_field(ui, "Text", text, "");
            },
            field,
        );
        forget_secrets(&harness.ctx);
        assert!(harness.state().0.is_empty());
        assert_eq!(harness.state().1, "text");
        // The field is known again, although it is the same one.
        harness.run();
        harness.state().0.0.lock().unwrap().push_str("another");
        forget_secrets(&harness.ctx);
        assert!(harness.state().0.is_empty());
    }

    #[test]
    fn toolkit_keeps_no_earlier_version_of_a_secret() {
        use egui_kittest::kittest::Queryable;
        let show = |ui: &mut Ui, secret: &mut SecretInput| {
            let id = secret.show(ui, "Passphrase").id;
            ui.data_mut(|data| data.insert_temp(egui::Id::unique("field"), id));
        };
        let mut harness = egui_kittest::Harness::new_ui_state(show, SecretInput::default());
        harness.get_by_label("Passphrase").focus();
        harness.run();
        for text in ["one", " two", " three"] {
            harness.get_by_label("Passphrase").type_text(text);
            harness.run();
        }
        let id = harness
            .ctx
            .data(|data| data.get_temp(egui::Id::unique("field")));
        let state = egui::text_edit::TextEditState::load(&harness.ctx, id.unwrap()).unwrap();
        let now = (egui::text::CCursorRange::default(), String::new());
        assert!(!state.undoer().has_undo(&now));
        assert!(!harness.state().is_empty());
    }

    #[test]
    fn new_passphrase_leaves_nothing_in_its_fields() {
        for unprotected in [false, true] {
            let mut fields = NewPassphrase {
                passphrase: SecretInput::typed("secret"),
                repeat: SecretInput::typed("secret"),
                unprotected,
            };
            let taken = fields.take();
            let taken = taken.as_ref().map(ExposeSecret::expose_secret);
            assert_eq!(taken, (!unprotected).then_some("secret"));
            assert!(fields.passphrase.is_empty() && fields.repeat.is_empty());
        }
    }
}
