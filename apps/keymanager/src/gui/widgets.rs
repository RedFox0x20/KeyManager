//! Small building blocks shared by the pages.

use super::accessible::announce;
use super::advisory::{self, Before};
use super::clipboard::copy_secret;
use super::theme::{self, Tone};
use super::worker::Task;
use egui::{
    CornerRadius, Frame, Margin, OutputCommand, Response, RichText, Role, Stroke, Ui, WidgetInfo,
};
use egui_phosphor::regular as icon;
use km_core::algorithm::{Family, Strength};
use secrecy::SecretString;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};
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
    show_callout(ui, tone, text);
}

/// Like [`callout`], for the result of what the user did. Screen readers say it as soon as
/// it appears.
pub fn announced_callout(ui: &mut Ui, tone: Tone, text: &str) -> Response {
    let response = show_callout(ui, tone, text);
    announce(&response, tone == Tone::Error);
    response
}

/// Returns the text of the message.
fn show_callout(ui: &mut Ui, tone: Tone, text: &str) -> Response {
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
                ui.add(egui::Label::new(text).wrap())
            })
            .inner
        })
        .inner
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
pub const WIDEST_FIELD: f32 = 480.0;

/// Width of a button with this text, to leave space for it.
pub fn button_width(ui: &Ui, text: &str) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let color = ui.visuals().text_color();
    let text = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    (text.size().x + 2.0 * ui.spacing().button_padding.x).ceil()
}

/// Width for a field that uses the space of its column.
pub fn field_width(ui: &Ui) -> f32 {
    ui.available_width().min(WIDEST_FIELD)
}

/// The label of a control. If several controls have the same one, and only their place tells
/// them apart, screen readers say more than is shown.
#[derive(Clone, Copy)]
pub struct Caption<'a> {
    shown: &'a str,
    pub said: &'a str,
}

impl<'a> Caption<'a> {
    pub const fn said(shown: &'a str, said: &'a str) -> Self {
        Self { shown, said }
    }
}

impl<'a> From<&'a str> for Caption<'a> {
    fn from(text: &'a str) -> Self {
        Self::said(text, text)
    }
}

/// A control below its label, close enough to belong together.
pub fn labelled<'a>(
    ui: &mut Ui,
    label: impl Into<Caption<'a>>,
    control: impl FnOnce(&mut Ui) -> Response,
) -> Response {
    let Caption { shown, said } = label.into();
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        let caption = ui.label(shown);
        if said != shown {
            ui.ctx()
                .accesskit_node_builder(caption.id, |node| node.set_value(said));
        }
        control(ui).labelled_by(caption.id)
    })
    .inner
}

/// Tabs for the parts of a page.
pub fn tabs<T: Copy + PartialEq>(ui: &mut Ui, current: &mut T, tabs: &[(T, &str)]) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().button_padding = egui::vec2(14.0, 7.0);
        for &(tab, name) in tabs {
            let is_open = *current == tab;
            let response = ui.selectable_label(is_open, item_text(name));
            ui.ctx().accesskit_node_builder(response.id, |node| {
                node.set_role(egui::accesskit::Role::Tab);
                node.set_selected(is_open);
            });
            if response.clicked() {
                *current = tab;
            }
        }
    });
    section_gap(ui);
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

/// Like [`card`], with a title that stays on one line, so that cards beside each other have
/// their contents at the same height. The pointer shows the whole title.
pub fn card_beside<R>(ui: &mut Ui, title: &str, contents: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame(ui, |ui| {
        let title = RichText::new(title).text_style(theme::section_style());
        ui.add(egui::Label::new(title).truncate());
        contents(ui)
    })
}

/// How long something takes before the user is told for how long it already runs.
const SHORT_WAIT: Duration = Duration::from_secs(3);

/// Since when, and in which frame, a [`working`] was shown.
#[derive(Clone, Copy)]
struct Shown {
    since: Instant,
    frame: u64,
}

/// For how long this work has been shown without a break.
pub fn waited(ctx: &egui::Context, what: &str) -> Duration {
    let id = egui::Id::unique(("working", what));
    let frame = ctx.cumulative_pass_nr();
    let before = ctx.data(|data| data.get_temp::<Shown>(id));
    // A frame can be missing when the page changes. Hidden windows draw none at all.
    let before = before.filter(|shown| frame.saturating_sub(shown.frame) <= 2);
    let since = before.map_or_else(Instant::now, |shown| shown.since);
    ctx.data_mut(|data| data.insert_temp(id, Shown { since, frame }));
    since.elapsed()
}

/// What is being done, and for how long already, if that is worth telling.
fn working_text(what: &str, time: Duration) -> String {
    if time < SHORT_WAIT {
        format!("{what}…")
    } else {
        format!("{what}… {} s", time.as_secs())
    }
}

/// Shows that something runs in the background, and what it is. The time that goes on
/// tells the user that the program is not stuck.
pub fn working(ui: &mut Ui, what: &str) {
    let text = working_text(what, waited(ui.ctx(), what));
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(text);
    });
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
            working(ui, "Loading");
            return None;
        }
        Task::Done(Ok(value)) => return Some(value),
        Task::Done(Err(error)) => error.as_str(),
        Task::Failed => failed,
    };
    announced_callout(ui, Tone::Error, error);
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
            let end = egui::Layout::right_to_left(egui::Align::Center);
            ui.with_layout(end, |ui| {
                let name = format!("Hide {title}");
                let hide = icon_button(ui, icon::EYE_SLASH, &name, true).clicked();
                // What is left over, where a long title wraps.
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    section_title(ui, title);
                });
                hide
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
    let shown = Frame::new()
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
        });
    #[cfg(test)]
    note_card(ui, shown.response.rect);
    shown.inner
}

/// The areas of the cards that were drawn in a pass.
#[cfg(test)]
type Cards = (u64, Vec<egui::Rect>);

#[cfg(test)]
const CARDS: &str = "cards for tests";

/// Remembers where a card is, for [`drawn_cards`].
#[cfg(test)]
pub fn note_card(ui: &Ui, area: egui::Rect) {
    if ui.layer_id() != egui::LayerId::background() {
        return;
    }
    let pass = ui.ctx().cumulative_pass_nr();
    ui.data_mut(|data| {
        let cards: &mut Cards = data.get_temp_mut_or_default(egui::Id::unique(CARDS));
        if cards.0 != pass {
            *cards = (pass, Vec::new());
        }
        cards.1.push(area);
    });
}

/// Where the cards of the page are, without those in dialogs.
#[cfg(test)]
pub fn drawn_cards(ctx: &egui::Context) -> Vec<egui::Rect> {
    let cards: Option<Cards> = ctx.data(|data| data.get_temp(egui::Id::unique(CARDS)));
    cards.unwrap_or_default().1
}

/// What is wrong with the cards that are visible now.
#[cfg(test)]
pub fn card_problems(ctx: &egui::Context, right: f32) -> Vec<String> {
    let cards = drawn_cards(ctx);
    let mut problems = Vec::new();
    let has = |one: &egui::Rect, other: &egui::Rect| one.expand(0.5).contains_rect(*other);
    for (at, card) in cards.iter().enumerate() {
        if card.right() > right + 0.5 {
            problems.push(format!("{card:?} ends after {right}"));
        }
        for other in &cards[at + 1..] {
            let common = card.intersect(*other);
            let overlaps = common.width() > 0.5 && common.height() > 0.5;
            if overlaps && !has(card, other) && !has(other, card) {
                problems.push(format!("{card:?} covers {other:?}"));
            }
        }
    }
    problems
}

/// How an algorithm stands up to quantum computers.
pub const fn explain_strength(strength: Strength) -> &'static str {
    match strength {
        Strength::PostQuantum => "Uses only post-quantum algorithms.",
        Strength::Hybrid => {
            "Combines a post-quantum and a classical algorithm. An attacker must break both."
        }
        Strength::Classical => {
            "A large quantum computer could break it, and data recorded now could be decrypted \
             later. An advisory says how soon to replace it."
        }
    }
}

/// A few words on a coloured background.
pub fn badge(ui: &mut Ui, tone: Tone, text: &str) -> Response {
    let response = draw_badge(ui, tone, text, egui::Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, text));
    response
}

/// A badge that does something when it is clicked.
pub fn badge_button(ui: &mut Ui, tone: Tone, text: &str) -> Response {
    let response = draw_badge(ui, tone, text, egui::Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), text));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn draw_badge(ui: &mut Ui, tone: Tone, text: &str, sense: egui::Sense) -> Response {
    let (color, fill) = theme::tone_colors(tone, ui.visuals());
    let font = egui::TextStyle::Small.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    // Drawn here, because a frame would be as high as the buttons beside it.
    let margin = egui::vec2(8.0, 3.0);
    let size = galley.size() + 2.0 * margin;
    let (area, response) = ui.allocate_exact_size(size, sense);
    ui.painter().rect_filled(area, CornerRadius::same(10), fill);
    if sense.senses_click() {
        // Tells it from the badges that do nothing.
        let width = if response.hovered() { 2.0 } else { 1.0 };
        let stroke = Stroke::new(width, color);
        let inside = egui::StrokeKind::Inside;
        ui.painter()
            .rect_stroke(area, CornerRadius::same(10), stroke, inside);
    }
    ui.painter().galley(area.min + margin, galley, color);
    response
}

/// Shows how an algorithm stands up to quantum computers.
pub fn strength_badge(ui: &mut Ui, strength: Strength) -> Response {
    badge(ui, strength.into(), strength.label()).on_hover_text(explain_strength(strength))
}

/// Shows the same, and in a few words what else matters about an algorithm.
/// The pointer shows the whole `note`. For forms, which an advisory closes after a question.
pub fn algorithm_badges(
    ui: &mut Ui,
    strength: Strength,
    family: Option<Family>,
    brief: &str,
    note: &str,
) {
    ui.horizontal_wrapped(|ui| {
        strength_badge(ui, strength);
        advisory::badge(ui, family, Before::Question);
        badge(ui, Tone::Neutral, brief).on_hover_text(note);
    });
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
        self.show_with(ui, label, width, "")
    }

    /// The same with a field of this width, or as wide as there is space.
    pub fn show_sized(&mut self, ui: &mut Ui, label: &str, width: f32) -> Response {
        self.show_with(ui, label, width, "")
    }

    /// `hint` is what an empty field says.
    pub fn show_with<'a>(
        &mut self,
        ui: &mut Ui,
        label: impl Into<Caption<'a>>,
        width: f32,
        hint: &'static str,
    ) -> Response {
        SecretFields::of(ui.ctx()).add(&self.0);
        let mut secret = lock(&self.0);
        labelled(ui, label, |ui| {
            let field = egui::TextEdit::singleline(&mut **secret)
                .password(true)
                .hint_text(hint)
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
pub fn text_field<'a>(
    ui: &mut Ui,
    label: impl Into<Caption<'a>>,
    text: &mut String,
    hint: &'static str,
) -> Response {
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

/// Whether the user comes back to the window. Files, and the state of other programs, may
/// have changed meanwhile.
pub fn came_back(ui: &Ui) -> bool {
    let focus = |event: &egui::Event| matches!(event, egui::Event::WindowFocused(true));
    ui.input(|input| input.events.iter().any(focus))
}

/// Button that starts the main action of a form.
pub fn primary_button(ui: &mut Ui, text: impl Into<String>, enabled: bool) -> bool {
    let fill = ui.visuals().selection.bg_fill;
    let color = theme::readable_on(fill);
    let button = egui::Button::new(RichText::new(text).color(color)).fill(fill);
    ui.add_enabled(enabled, button).clicked()
}

/// Shows a dialog above the window, with something to read or a question. Returns whether
/// the user dismissed it by pressing Escape or clicking beside it, and the result of
/// `contents`. Dialogs with fields use [`form_dialog`], or `Dialogs`, which also takes care
/// of their work.
pub fn dialog<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    contents: impl FnOnce(&mut Ui) -> R,
) -> (bool, R) {
    show_dialog(ctx, id, width, false, contents)
}

/// Shows a dialog with fields. The first text field has the focus when the dialog opens,
/// and a click beside it does nothing, because the input would be lost.
pub fn form_dialog<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    contents: impl FnOnce(&mut Ui) -> R,
) -> (bool, R) {
    show_dialog(ctx, id, width, true, contents)
}

/// Treats a dialog as if it had just opened, because something else is in it now.
pub fn start_again(ctx: &egui::Context, id: &str) {
    ctx.data_mut(|data| data.remove::<OpenDialog>(egui::Id::unique(id)));
}

/// What to remember about a dialog while it is open.
#[derive(Clone, Copy)]
struct OpenDialog {
    /// When it was drawn last.
    pass: u64,
    /// Whether the first field still has to get the focus.
    awaits_focus: bool,
}

/// The Enter key, pressed in a dialog where it can stand for the main button.
#[derive(Clone, Copy)]
struct Enter {
    layer: egui::LayerId,
    pass: u64,
    /// The text field that had the focus.
    field: Option<egui::Id>,
}

impl Enter {
    fn id() -> egui::Id {
        egui::Id::unique("enter in a dialog")
    }

    /// Looks for the key, before a field takes it.
    fn find(ctx: &egui::Context, layer: egui::LayerId) -> Option<Self> {
        let pressed = ctx.input(|input| {
            input.events.iter().any(|event| {
                // A key that is held down belongs to what was there before.
                let is_enter = matches!(
                    event,
                    egui::Event::Key {
                        key: egui::Key::Enter,
                        pressed: true,
                        repeat: false,
                        ..
                    }
                );
                is_enter && input.modifiers.is_none()
            })
        });
        let is_on_top = ctx.memory(|memory| memory.top_modal_layer() == Some(layer));
        if !pressed || !is_on_top || egui::Popup::is_any_open(ctx) {
            return None;
        }
        let field = ctx.memory(egui::Memory::focused);
        // Buttons and choices react to the key themselves.
        if field.is_some() && !ctx.text_edit_focused() {
            return None;
        }
        let pass = ctx.cumulative_pass_nr();
        Some(Self { layer, pass, field })
    }

    /// Whether the key was meant for the main button of this dialog, which can or cannot be
    /// used now.
    fn presses_button(ui: &Ui, enabled: bool) -> bool {
        let Some(enter) = ui.data(|data| data.get_temp::<Self>(Self::id())) else {
            return false;
        };
        if enter.layer != ui.layer_id() || enter.pass != ui.ctx().cumulative_pass_nr() {
            return false;
        }
        if let Some(field) = enter.field {
            // Only a field with one line gives up the focus. In others, the key starts a
            // new line.
            if ui.memory(|memory| memory.has_focus(field)) {
                return false;
            }
            if !enabled {
                ui.memory_mut(|memory| memory.request_focus(field));
            }
        }
        enabled
    }
}

/// Gives the focus to the first text field of a dialog, once there is one. Returns whether
/// that still has to happen.
fn focus_first_field(ctx: &egui::Context, layer: egui::LayerId) -> bool {
    if ctx.memory(|memory| memory.focused().is_some()) {
        // The user was faster.
        return false;
    }
    let controls: Vec<_> = ctx.viewport(|viewport| {
        let widgets = viewport.this_pass.widgets.get_layer(layer);
        let widgets = widgets.filter(|widget| widget.enabled && widget.sense.is_focusable());
        widgets.map(|widget| widget.id).collect()
    });
    let mut controls = controls.into_iter();
    let field = controls.find(|id| egui::text_edit::TextEditState::load(ctx, *id).is_some());
    if let Some(field) = field {
        ctx.memory_mut(|memory| memory.request_focus(field));
        ctx.request_repaint();
    }
    field.is_none()
}

fn show_dialog<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    has_input: bool,
    contents: impl FnOnce(&mut Ui) -> R,
) -> (bool, R) {
    let id = egui::Id::unique(id);
    let pass = ctx.cumulative_pass_nr();
    let before = ctx.data(|data| data.get_temp::<OpenDialog>(id));
    let before = before.filter(|open| open.pass + 1 >= pass);
    if before.is_none() {
        // Otherwise the keyboard would still work on the page below.
        ctx.memory_mut(egui::Memory::stop_text_input);
    }
    let frame = Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20));
    let shown = egui::Modal::new(id).frame(frame).show(ctx, |ui| {
        let enter = before.and_then(|_| Enter::find(ctx, ui.layer_id()));
        if let Some(enter) = enter {
            ctx.data_mut(|data| data.insert_temp(Enter::id(), enter));
        }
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
    let mut awaits_focus = before.map_or(has_input, |open| open.awaits_focus);
    if awaits_focus {
        awaits_focus = focus_first_field(ctx, shown.response.layer_id);
    }
    ctx.data_mut(|data| data.insert_temp(id, OpenDialog { pass, awaits_focus }));
    let is_dismissed = if has_input && advisory::closes_forms(ctx) {
        true
    } else if has_input {
        shown.is_top_modal
            && !shown.any_popup_open
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    } else {
        shown.should_close()
    };
    (is_dismissed, shown.inner)
}

/// Shows how a text would change.
pub fn diff_lines(ui: &mut Ui, old: &str, new: &str) {
    let diff = similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .to_string();
    for line in diff.lines() {
        let text = RichText::new(line).monospace();
        ui.label(text.color(diff_color(line, ui.visuals())));
    }
}

fn diff_color(line: &str, visuals: &egui::Visuals) -> egui::Color32 {
    let tone = match line.as_bytes().first() {
        Some(b'+') => Tone::Good,
        Some(b'-') => Tone::Error,
        _ => Tone::Neutral,
    };
    theme::tone_colors(tone, visuals).0
}

/// Cancel button and main button at the end of a dialog. Returns whether each was used.
/// Enter also presses the main button, unless the focus is where the key means something
/// else. For what cannot be undone, there is [`delete_buttons`].
///
/// ```ignore
/// match buttons(ui, "Create key", problem.is_none()) {
///     (true, _) => Action::Close,
///     (_, true) => Action::Run(work),
///     _ => Action::None,
/// }
/// ```
pub fn buttons(ui: &mut Ui, label: &str, enabled: bool) -> (bool, bool) {
    let (cancel, _, go) = step_buttons(ui, false, label, enabled);
    (cancel, go)
}

/// Like [`buttons`], for a dialog with several steps. Returns whether to cancel, to go back
/// and to go on.
pub fn step_buttons(ui: &mut Ui, has_back: bool, label: &str, enabled: bool) -> (bool, bool, bool) {
    ui.add_space(8.0);
    let (cancel, back, clicked) = ui
        .horizontal(|ui| {
            let cancel = ui.button("Cancel").clicked();
            let back = has_back && ui.button("Back").clicked();
            (cancel, back, primary_button(ui, label, enabled))
        })
        .inner;
    let entered = Enter::presses_button(ui, enabled && ui.is_enabled());
    (cancel, back, clicked || entered)
}

/// Like [`buttons`], for what deletes something or cannot be undone. Enter does nothing
/// here, so that nobody agrees by accident.
pub fn delete_buttons(ui: &mut Ui, label: &str, enabled: bool) -> (bool, bool) {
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
    /// Whether empty fields mean that there is none.
    is_optional: bool,
}

impl NewPassphrase {
    /// Fields that can stay empty for a key without a passphrase.
    pub fn optional() -> Self {
        Self {
            is_optional: true,
            ..Self::default()
        }
    }

    pub fn show(&mut self, ui: &mut Ui) {
        ui.checkbox(&mut self.unprotected, "No password (less secure)");
        if !self.unprotected {
            self.passphrase.show(ui, "Password");
            self.repeat.show(ui, "Repeat password");
        }
    }

    /// Only the fields, beside each other if there is space. For [`Self::optional`].
    pub fn show_fields(&mut self, ui: &mut Ui, (first, second): (Caption<'_>, Caption<'_>)) {
        columns(ui, 2, 160.0, |ui, index| {
            let (field, label) = if index == 0 {
                (&mut self.passphrase, first)
            } else {
                (&mut self.repeat, second)
            };
            let width = field_width(ui);
            field.show_with(ui, label, width, "No password");
        });
    }

    /// Explains why the passphrase cannot be used yet.
    pub fn problem(&self) -> Option<&'static str> {
        if self.unprotected {
            None
        } else if self.passphrase.is_empty() && !self.is_optional {
            Some("Enter a password, or choose to store the key without one.")
        } else if !self.passphrase.matches(&self.repeat) {
            Some("The passwords do not match.")
        } else {
            None
        }
    }

    /// Hands over the passphrase, or `None` for an unprotected key. Both fields are
    /// empty afterwards.
    pub fn take(&mut self) -> Option<SecretString> {
        self.repeat = SecretInput::default();
        let is_none = self.unprotected || (self.is_optional && self.passphrase.is_empty());
        let passphrase = self.passphrase.take();
        (!is_none).then_some(passphrase)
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
                secret.show(ui, "Password");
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
    fn long_work_tells_for_how_long_it_runs() {
        let text = |millis| working_text("Signing", Duration::from_millis(millis));
        assert_eq!(text(2_900), "Signing…");
        assert_eq!(text(75_400), "Signing… 75 s");
    }

    #[test]
    fn time_starts_again_with_other_work() {
        let mut harness = egui_kittest::Harness::new_ui_state(
            |ui, (is_shown, time): &mut (bool, Duration)| {
                if *is_shown {
                    *time = waited(ui.ctx(), "Signing");
                }
            },
            (true, Duration::ZERO),
        );
        std::thread::sleep(Duration::from_millis(60));
        harness.run_steps(1);
        assert!(harness.state().1 >= Duration::from_millis(60));
        harness.state_mut().0 = false;
        harness.run_steps(4);
        harness.state_mut().0 = true;
        harness.run_steps(1);
        assert!(harness.state().1 < Duration::from_millis(60));
    }

    #[test]
    fn toolkit_keeps_no_earlier_version_of_a_secret() {
        use egui_kittest::kittest::Queryable;
        let show = |ui: &mut Ui, secret: &mut SecretInput| {
            let id = secret.show(ui, "Password").id;
            ui.data_mut(|data| data.insert_temp(egui::Id::unique("field"), id));
        };
        let mut harness = egui_kittest::Harness::new_ui_state(show, SecretInput::default());
        harness.get_by_label("Password").focus();
        harness.run();
        for text in ["one", " two", " three"] {
            harness.get_by_label("Password").type_text(text);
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
                is_optional: false,
            };
            let taken = fields.take();
            let taken = taken.as_ref().map(ExposeSecret::expose_secret);
            assert_eq!(taken, (!unprotected).then_some("secret"));
            assert!(fields.passphrase.is_empty() && fields.repeat.is_empty());
        }
    }

    #[derive(Default)]
    struct Form {
        is_deletion: bool,
        has_two_lines: bool,
        text: String,
        /// How often the main button was used.
        pressed: usize,
        dismissed: usize,
    }

    /// A dialog with a field, above a page with another one.
    fn form(form: Form) -> egui_kittest::Harness<'static, Form> {
        let show = |ui: &mut Ui, form: &mut Form| {
            text_field(ui, "Page", &mut String::new(), "");
            let (dismissed, pressed) = form_dialog(ui.ctx(), "test", 300.0, |ui| {
                ui.checkbox(&mut true, "Choice");
                if form.has_two_lines {
                    labelled(ui, "Name", |ui| ui.text_edit_multiline(&mut form.text));
                } else {
                    text_field(ui, "Name", &mut form.text, "");
                }
                if form.is_deletion {
                    delete_buttons(ui, "Do it", true).1
                } else {
                    let enabled = form.text != "wrong";
                    buttons(ui, "Do it", enabled).1
                }
            });
            form.pressed += usize::from(pressed);
            form.dismissed += usize::from(dismissed);
        };
        let builder = egui_kittest::Harness::builder().with_size([600.0, 400.0]);
        let mut harness = builder.build_ui_state(show, form);
        harness.run();
        harness
    }

    #[test]
    fn first_field_of_a_dialog_gets_what_is_typed() {
        let mut harness = form(Form::default());
        harness.event(egui::Event::Text("hello".to_owned()));
        harness.run();
        assert_eq!(harness.state().text, "hello");
    }

    #[test]
    fn enter_presses_the_main_button_once() {
        let mut harness = form(Form::default());
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().pressed, 1);
        // Also when no control has the focus.
        harness.ctx.memory_mut(egui::Memory::stop_text_input);
        harness.run();
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().pressed, 2);
    }

    #[test]
    fn enter_deletes_nothing() {
        let mut harness = form(Form {
            is_deletion: true,
            ..Form::default()
        });
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().pressed, 0);
    }

    #[test]
    fn enter_keeps_its_meaning_in_other_controls() {
        use egui_kittest::kittest::Queryable;
        let mut harness = form(Form {
            has_two_lines: true,
            ..Form::default()
        });
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().text, "\n");
        harness.get_by_label("Choice").focus();
        harness.run();
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().pressed, 0);
    }

    #[test]
    fn enter_with_wrong_input_stays_in_the_field() {
        let mut harness = form(Form {
            text: "wrong".to_owned(),
            ..Form::default()
        });
        harness.key_press(egui::Key::Enter);
        harness.run();
        harness.event(egui::Event::Text("er".to_owned()));
        harness.run();
        assert_eq!(harness.state().pressed, 0);
        assert!(harness.state().text.contains("er"));
        assert_ne!(harness.state().text, "wrong");
    }

    #[test]
    fn only_escape_dismisses_a_dialog_with_fields() {
        let mut harness = form(Form::default());
        let beside = egui::pos2(5.0, 390.0);
        harness.hover_at(beside);
        harness.run();
        for pressed in [true, false] {
            harness.event(egui::Event::PointerButton {
                pos: beside,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            harness.run();
        }
        assert_eq!(harness.state().dismissed, 0);
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert_eq!(harness.state().dismissed, 1);
    }

    #[test]
    fn changes_of_a_text_are_readable_in_both_themes() {
        let ctx = egui::Context::default();
        theme::apply(&ctx, &km_core::settings::Appearance::default());
        for dark in [true, false] {
            let style = ctx.style_of(egui::Theme::from_dark_mode(dark));
            for line in ["+ new", "- old", " same", "@@ -1 +1 @@"] {
                let color = diff_color(line, &style.visuals);
                let contrast = theme::contrast_in_theme(color, dark);
                assert!(contrast >= 4.5, "{line}, dark: {dark}: {contrast}");
            }
        }
    }
}
