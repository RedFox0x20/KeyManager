//! Entries as a list with the details of the selected one beside it, or as cards
//! with their actions, which open all details in a dialog. Pages with keys, hosts, people or
//! certificates use it.

use super::theme::{self, Tone};
use super::widgets::{
    badge, card_frame, description, dialog, explain_strength, follow_focus, icon_button, item_text,
    section_title,
};
use egui::{
    Align, EventFilter, Frame, Key, Layout, Margin, Response, RichText, Role, ScrollArea, Sense,
    Stroke, TextStyle, TextWrapMode, Ui, UiBuilder, WidgetInfo, WidgetText,
};
use egui_phosphor::regular as icon;
use km_core::algorithm::Strength;
use km_core::settings::ListView;
use std::collections::HashMap;

/// From this width on, the details are beside the list and not below it.
const WIDE: f32 = 700.0;
/// Space between cards.
const CARD_GAP: f32 = 14.0;
/// Width of the dialog with the details of a card, if the window has the space.
const DIALOG: f32 = 640.0;

/// From this number of entries on, only those near the visible part are drawn completely.
const LONG: usize = 50;

/// A few words about an entry.
#[derive(Debug, Clone)]
pub struct Badge {
    pub tone: Tone,
    pub text: String,
    /// Appears when the pointer rests on it.
    pub explanation: String,
}

impl Badge {
    pub fn new(tone: Tone, text: impl Into<String>, explanation: impl Into<String>) -> Self {
        Self {
            tone,
            text: text.into(),
            explanation: explanation.into(),
        }
    }
}

impl From<Strength> for Badge {
    fn from(strength: Strength) -> Self {
        Self::new(
            strength.into(),
            strength.label(),
            explain_strength(strength),
        )
    }
}

/// Where a page draws an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// On its card, below the title. There is little space.
    Card,
    /// Beside the list, or in the dialog that a card opens.
    Details,
}

/// Button on an entry of the list that works without selecting it first.
#[derive(Debug, Clone)]
pub struct Action {
    pub symbol: &'static str,
    /// What it does, such as `Connect to web`.
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Entry {
    /// Tells it apart from all others on the page.
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub badges: Vec<Badge>,
    pub action: Option<Action>,
}

/// Entries that belong together.
#[derive(Debug, Clone, Default)]
pub struct Group {
    /// Not shown if it is empty.
    pub title: String,
    pub entries: Vec<Entry>,
}

/// Draws an entry with this identifier.
type Draw<'a> = &'a mut dyn FnMut(&mut Ui, &str, Place);

/// The heights of entries, for a long list.
#[derive(Debug, Default)]
struct Heights {
    /// What they depend on besides the entry: the view, its width and the size of the text.
    layout: Option<(ListView, f32, f32)>,
    known: HashMap<String, f32>,
}

/// Remembers which entry is selected.
#[derive(Debug, Default)]
pub struct Browser {
    /// Identifier of the selected entry. It need not exist any more.
    pub selected: Option<String>,
    /// Whether to move the keyboard focus to the selected entry.
    moved: bool,
    /// How far an arrow key moves the selection.
    step: isize,
    /// Whether to scroll to the details, because they are below the list.
    find_details: bool,
    /// Whether the dialog with the details of a card is open.
    is_open: bool,
    heights: Heights,
    /// The entry with the control that has the keyboard focus. It is always drawn, or the
    /// control would lose the focus.
    focused: Option<String>,
    /// Another number than [`LONG`], to compare.
    #[cfg(test)]
    long_from: Option<usize>,
}

/// Lets the user choose between lines and cards.
pub fn view_switch(ui: &mut Ui, view: &mut ListView) {
    for (value, symbol, name) in [
        (ListView::List, icon::LIST, "Show as a list"),
        (ListView::Grid, icon::SQUARES_FOUR, "Show as cards"),
    ] {
        let is_chosen = *view == value;
        let response = ui.add(egui::Button::new(symbol).selected(is_chosen));
        response
            .widget_info(|| WidgetInfo::selected(Role::Button, ui.is_enabled(), is_chosen, name));
        if response.on_hover_text(name).clicked() {
            *view = value;
        }
    }
}

impl Browser {
    /// Opens the details of an entry, also if they are in a dialog.
    pub fn open(&mut self, id: String) {
        self.selected = Some(id);
        self.is_open = true;
        self.find_details = true;
    }

    /// Fills the rest of the page. `draw` draws the entry with an identifier: all
    /// about it, or what belongs on its card below the title. Returns the
    /// identifier of the entry whose button in the list was clicked.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        view: ListView,
        groups: &[Group],
        mut draw: impl FnMut(&mut Ui, &str, Place),
    ) -> Option<String> {
        let draw: Draw<'_> = &mut draw;
        let space = ui.available_size();
        let is_wide = space.x >= WIDE;
        let mut entries = groups.iter().flat_map(|group| &group.entries);
        let is_known = |entry: &Entry| Some(&entry.id) == self.selected.as_ref();
        if !entries.clone().any(is_known) {
            // Beside a list, there would only be an empty space.
            let first = entries.next().filter(|_| is_wide && view == ListView::List);
            self.selected = first.map(|entry| entry.id.clone());
        }
        let selected = groups
            .iter()
            .flat_map(|group| &group.entries)
            .find(|entry| Some(&entry.id) == self.selected.as_ref());

        let Some(entry) = selected else {
            return pane(ui, "entries", |ui| self.entries(ui, view, groups, draw));
        };
        let entry = entry.clone();
        if view == ListView::Grid {
            // The cards keep the whole page, also while the details are open.
            let clicked = pane(ui, "entries", |ui| self.entries(ui, view, groups, draw));
            if self.is_open {
                self.open_details(ui, &entry, draw);
            }
            return clicked;
        }
        self.is_open = false;
        if !is_wide {
            return pane(ui, "entries", |ui| {
                let clicked = self.entries(ui, view, groups, draw);
                let top = ui.cursor().min;
                show_details(ui, &entry, draw);
                if std::mem::take(&mut self.find_details) {
                    let area = egui::Rect::from_min_max(top, ui.min_rect().max);
                    ui.scroll_to_rect(area, Some(Align::Min));
                }
                clicked
            });
        }
        let gap = ui.spacing().item_spacing.x * 1.5;
        let beside = space.x - (space.x * 0.36).clamp(260.0, 420.0);
        let (area, _) = ui.allocate_exact_size(space, Sense::hover());
        let (left, right) = area.split_left_right_at_x(area.right() - beside);
        let left = left.with_max_x(left.right() - gap);
        let mut ui_of = |area| {
            let layout = Layout::top_down(Align::Min);
            ui.new_child(UiBuilder::new().max_rect(area).layout(layout))
        };
        let clicked = pane(&mut ui_of(left), "entries", |ui| {
            self.entries(ui, view, groups, draw)
        });
        self.find_details = false;
        // Each entry keeps its own scroll position.
        pane(&mut ui_of(right), ("details", &entry.id), |ui| {
            show_details(ui, &entry, draw);
        });
        clicked
    }

    /// Shows the details of a card above the page.
    fn open_details(&mut self, ui: &Ui, entry: &Entry, draw: Draw<'_>) {
        // Leaves space for the margin of the dialog and a part of the page.
        let width = DIALOG.min(ui.ctx().content_rect().width() - 84.0);
        let (dismissed, is_closed) = dialog(ui.ctx(), "entry-details", width, |ui| {
            let is_closed = ui.horizontal(|ui| {
                let end = Layout::right_to_left(Align::Center);
                ui.with_layout(end, |ui| {
                    let is_closed = icon_button(ui, icon::X, "Close details", true).clicked();
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        let title = RichText::new(&entry.title);
                        let title = title.text_style(theme::section_style());
                        ui.add(egui::Label::new(title).truncate());
                    });
                    is_closed
                })
                .inner
            });
            ui.push_id(&entry.id, |ui| draw(ui, &entry.id, Place::Details));
            is_closed.inner
        });
        if dismissed || is_closed {
            self.is_open = false;
        }
    }

    fn entries(
        &mut self,
        ui: &mut Ui,
        view: ListView,
        groups: &[Group],
        draw: Draw<'_>,
    ) -> Option<String> {
        let mut clicked = None;
        let mut is_first = true;
        let long_from = LONG;
        #[cfg(test)]
        let long_from = self.long_from.unwrap_or(long_from);
        let count: usize = groups.iter().map(|group| group.entries.len()).sum();
        let is_long = count >= long_from;
        let text = TextStyle::Body.resolve(ui.style()).size;
        let layout = is_long.then(|| (view, ui.available_width(), text));
        if self.heights.layout != layout {
            self.heights.layout = layout;
            self.heights.known.clear();
        }
        for group in groups.iter().filter(|group| !group.entries.is_empty()) {
            if !group.title.is_empty() {
                if !std::mem::take(&mut is_first) {
                    ui.add_space(ui.spacing().item_spacing.y);
                }
                description(ui, format!("{} ({})", group.title, group.entries.len()));
            }
            let columns = match view {
                ListView::List => 1,
                ListView::Grid => cards_in(ui.available_width(), card_width(ui)),
            };
            ui.scope(|ui| {
                if view == ListView::List {
                    ui.spacing_mut().item_spacing.y = 6.0;
                } else {
                    ui.spacing_mut().item_spacing.y = CARD_GAP;
                }
                for row in group.entries.chunks(columns) {
                    let space = self.space_of(ui, row, view);
                    if view == ListView::Grid {
                        self.cards(ui, row, space, draw);
                        continue;
                    }
                    for entry in row {
                        self.entry(ui, entry, view, space, |ui| {
                            if contents(ui, entry) {
                                clicked = Some(entry.id.clone());
                            }
                        });
                    }
                }
            });
        }
        self.move_selection(ui, groups);
        clicked
    }

    /// The space for entries beside each other that are far from the visible part, if their
    /// heights are known. It is enough to leave this space: they still have a name, can get
    /// the focus and can be selected.
    fn space_of(&self, ui: &Ui, row: &[Entry], view: ListView) -> Option<egui::Vec2> {
        if self.heights.layout.is_none() || ui.is_sizing_pass() {
            return None;
        }
        let is_focused = |entry: &Entry| Some(&entry.id) == self.focused.as_ref();
        if row.iter().any(is_focused) {
            return None;
        }
        let height = |entry: &Entry| self.heights.known.get(&entry.id).copied();
        let heights = row.iter().map(height).collect::<Option<Vec<_>>>()?;
        let height = heights.into_iter().fold(0.0, f32::max);
        let visible = ui.clip_rect();
        // Enough for the next step with a key or the wheel.
        let near = visible.y_range().expand(visible.height());
        let top = ui.cursor().top();
        if near.intersects(egui::Rangef::new(top, top + height)) {
            return None;
        }
        let width = match view {
            ListView::List => ui.available_width(),
            ListView::Grid => card_width(ui),
        };
        Some(egui::vec2(width, height))
    }

    /// Draws cards beside each other, which have the same height.
    fn cards(&mut self, ui: &mut Ui, row: &[Entry], space: Option<egui::Vec2>, draw: Draw<'_>) {
        let width = card_width(ui);
        let first = row.first().map(|entry| &entry.id);
        // What the highest one needed the last time.
        let id = ui.scope_id().with(("height of cards", first, row.len()));
        let height = ui.data(|data| data.get_temp::<f32>(id)).unwrap_or_default();
        let mut needed = 0.0_f32;
        let spacing = ui.spacing().item_spacing;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = CARD_GAP;
            for entry in row {
                let layout = Layout::top_down(Align::Min);
                ui.allocate_ui_with_layout(egui::vec2(width, 0.0), layout, |ui| {
                    ui.spacing_mut().item_spacing = spacing;
                    self.entry(ui, entry, ListView::Grid, space, |ui| {
                        card_contents(ui, entry, draw);
                        let used = ui.min_rect();
                        needed = needed.max(used.height());
                        // `set_min_height` would count from the end of the contents.
                        let size = egui::vec2(used.width(), height);
                        ui.expand_to_include_rect(egui::Rect::from_min_size(used.min, size));
                    });
                });
            }
        });
        if space.is_none() && (needed - height).abs() > 0.5 {
            ui.data_mut(|data| data.insert_temp(id, needed));
            ui.ctx()
                .request_discard("cards beside each other differ in height");
        }
    }

    /// Draws one entry with its contents, or only leaves `space` for it.
    fn entry(
        &mut self,
        ui: &mut Ui,
        entry: &Entry,
        view: ListView,
        space: Option<egui::Vec2>,
        contents: impl FnOnce(&mut Ui),
    ) {
        let is_current = self.selected.as_ref() == Some(&entry.id);
        // A card only stands out while its details are open.
        let is_selected = is_current && (view == ListView::List || self.is_open);
        let builder = UiBuilder::new()
            .id_salt(("entry", &entry.id))
            .sense(Sense::click());
        let shown = ui.scope_builder(builder, |ui| {
            if let Some(space) = space {
                ui.allocate_space(space);
                return;
            }
            let response = ui.response();
            let visuals = ui.visuals();
            let fill = if is_selected {
                theme::selected_fill(visuals)
            } else if response.hovered() {
                theme::hover_fill(visuals)
            } else {
                theme::card_fill(visuals)
            };
            let border = if is_selected {
                visuals.selection.bg_fill
            } else {
                visuals.widgets.noninteractive.bg_stroke.color
            };
            let margin = match view {
                ListView::List => Margin::symmetric(12, 10),
                ListView::Grid => Margin::symmetric(14, 14),
            };
            Frame::new()
                .fill(fill)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(visuals.window_corner_radius)
                .inner_margin(margin)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    contents(ui);
                });
        });
        let response = shown.response;
        #[cfg(test)]
        super::widgets::note_card(ui, response.rect);
        if space.is_none() && self.heights.layout.is_some() {
            self.remember(ui, entry, &response);
        }
        response.widget_info(|| {
            WidgetInfo::selected(Role::Button, ui.is_enabled(), is_selected, &entry.title)
        });
        let about = std::iter::once(entry.subtitle.as_str())
            .chain(entry.badges.iter().map(|badge| badge.text.as_str()))
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        ui.ctx()
            .accesskit_node_builder(response.id, |node| node.set_description(about));
        self.react(ui, &response, entry, is_current);
    }

    /// Notes what is needed to skip the entry later.
    fn remember(&mut self, ui: &Ui, entry: &Entry, shown: &Response) {
        let height = shown.rect.height();
        if self.heights.known.get(&entry.id) != Some(&height) {
            self.heights.known.insert(entry.id.clone(), height);
        }
        let focused = ui.memory(egui::Memory::focused);
        let control = focused.and_then(|id| ui.ctx().read_response(id));
        let is_inside = control.is_some_and(|control| {
            control.layer_id == ui.layer_id() && shown.rect.contains(control.rect.center())
        });
        if is_inside {
            self.focused = Some(entry.id.clone());
        } else if self.focused.as_ref() == Some(&entry.id) {
            self.focused = None;
        }
    }

    fn react(&mut self, ui: &Ui, response: &Response, entry: &Entry, is_current: bool) {
        if response.clicked() {
            self.selected = Some(entry.id.clone());
            self.find_details = true;
            self.is_open = true;
        }
        if is_current && std::mem::take(&mut self.moved) {
            response.request_focus();
            response.scroll_to_me(None);
        }
        if response.has_focus() {
            // The arrow keys would move on to the button of the entry.
            let arrows = EventFilter {
                vertical_arrows: true,
                ..EventFilter::default()
            };
            ui.memory_mut(|memory| memory.set_focus_lock_filter(response.id, arrows));
            let pressed = |key| isize::from(ui.input(|input| input.key_pressed(key)));
            let step = pressed(Key::ArrowDown) - pressed(Key::ArrowUp);
            if step != 0 {
                self.selected = Some(entry.id.clone());
                self.step = step;
            }
        }
    }

    /// Selects the entry above or below, if an arrow key asked for that.
    fn move_selection(&mut self, ui: &Ui, groups: &[Group]) {
        let step = std::mem::take(&mut self.step);
        if step == 0 {
            return;
        }
        let all: Vec<_> = groups.iter().flat_map(|group| &group.entries).collect();
        let current = all
            .iter()
            .position(|entry| Some(&entry.id) == self.selected.as_ref());
        let next = current.and_then(|current| all.get(current.checked_add_signed(step)?));
        if let Some(entry) = next {
            self.selected = Some(entry.id.clone());
            self.moved = true;
            ui.ctx().request_repaint();
        }
    }
}

/// Draws the details beside or below a list.
fn show_details(ui: &mut Ui, entry: &Entry, draw: Draw<'_>) {
    card_frame(ui, |ui| {
        section_title(ui, &entry.title);
        ui.push_id(&entry.id, |ui| draw(ui, &entry.id, Place::Details));
    });
}

/// An area that scrolls by itself, and fills the space.
fn pane<R>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink(false)
        .show(ui, |ui| {
            let result = contents(ui);
            follow_focus(ui);
            result
        })
        .inner
}

/// Width of a card. It depends only on the size of the text, so that cards do not
/// change with the window, unless not even one fits.
fn card_width(ui: &Ui) -> f32 {
    // Space for four short buttons, whose padding does not grow with the text.
    let text = TextStyle::Body.resolve(ui.style()).size;
    text.mul_add(22.0, 151.0).min(ui.available_width())
}

/// How many cards of this width fit beside each other, but at least one.
fn cards_in(space: f32, width: f32) -> usize {
    let mut number = 1;
    let mut used = width;
    while used + CARD_GAP + width <= space {
        used += CARD_GAP + width;
        number += 1;
    }
    number
}

/// Sets the actions on a card apart from the facts above them.
pub fn card_actions<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(6.0);
    ui.horizontal_wrapped(contents).inner
}

/// Text on one line, cut off where the space ends. Screen readers get it from
/// the entry.
pub fn line(ui: &mut Ui, text: RichText) {
    let width = ui.available_width();
    let truncate = Some(TextWrapMode::Truncate);
    let galley = WidgetText::from(text).into_galley(ui, truncate, width, TextStyle::Body);
    let (area, response) = ui.allocate_exact_size(galley.size(), Sense::hover());
    let color = ui.visuals().text_color();
    if galley.elided {
        response.on_hover_text(galley.text());
    }
    ui.painter().galley(area.min, galley, color);
}

/// Draws what is on an entry of the list. Returns whether its button was clicked.
fn contents(ui: &mut Ui, entry: &Entry) -> bool {
    ui.spacing_mut().item_spacing.y = 4.0;
    let mut was_clicked = false;
    ui.horizontal_top(|ui| {
        let button = entry.action.as_ref().map_or(0.0, |action| {
            let font = TextStyle::Button.resolve(ui.style());
            let color = ui.visuals().text_color();
            let symbol = ui
                .painter()
                .layout_no_wrap(action.symbol.into(), font, color);
            symbol.size().x + 2.0 * ui.spacing().button_padding.x + ui.spacing().item_spacing.x
        });
        let width = ui.available_width() - button;
        ui.vertical(|ui| {
            ui.set_width(width);
            titles(ui, entry);
        });
        if let Some(action) = &entry.action {
            was_clicked = icon_button(ui, action.symbol, &action.name, action.enabled).clicked();
        }
    });
    badges(ui, entry);
    was_clicked
}

/// Draws what is on a card. The page adds more facts and the actions.
fn card_contents(ui: &mut Ui, entry: &Entry, draw: Draw<'_>) {
    // A click on a text should open the details, and not select the text.
    ui.style_mut().interaction.selectable_labels = false;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        titles(ui, entry);
        if !entry.badges.is_empty() {
            ui.add_space(4.0);
        }
        badges(ui, entry);
    });
    ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
    draw(ui, &entry.id, Place::Card);
}

fn titles(ui: &mut Ui, entry: &Entry) {
    line(ui, item_text(&entry.title));
    if !entry.subtitle.is_empty() {
        let text = RichText::new(&entry.subtitle);
        line(ui, text.text_style(theme::description_style()).weak());
    }
}

fn badges(ui: &mut Ui, entry: &Entry) {
    if entry.badges.is_empty() {
        return;
    }
    ui.scope(|ui| {
        // Only the badges decide how high their line is.
        ui.spacing_mut().interact_size.y = TextStyle::Small.resolve(ui.style()).size + 9.0;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for about in &entry.badges {
                badge(ui, about.tone, &about.text).on_hover_text(&about.explanation);
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    #[derive(Default)]
    struct State {
        browser: Browser,
        view: ListView,
        clicked: Vec<String>,
        /// Entries whose button on the card was clicked.
        acted: Vec<String>,
    }

    fn groups() -> [Group; 2] {
        let entry = |name: &str| Entry {
            id: name.to_owned(),
            title: name.to_owned(),
            subtitle: format!("about {name}"),
            action: Some(Action {
                symbol: icon::PLUS,
                name: format!("Use {name}"),
                enabled: true,
            }),
            ..Entry::default()
        };
        ["First", "Second"].map(|title| Group {
            title: title.to_owned(),
            entries: ["a", "b", "c"]
                .map(|name| entry(&format!("{name} {title}")))
                .into(),
        })
    }

    fn harness(view: ListView, width: f32) -> Harness<'static, State> {
        let state = State {
            view,
            ..State::default()
        };
        let mut harness = Harness::builder()
            .with_size([width, 700.0])
            .with_context_setup(theme::install_fonts)
            .build_ui_state(
                |ui, state: &mut State| {
                    let clicked = state
                        .browser
                        .show(ui, state.view, &groups(), |ui, id, place| {
                            if place == Place::Details {
                                ui.label(format!("Details of {id}"));
                                return;
                            }
                            // Cards that need more space than others.
                            if id.starts_with('b') {
                                ui.label("More\nabout\nthis");
                            }
                            if ui.button(format!("Act on {id}")).clicked() {
                                state.acted.push(id.to_owned());
                            }
                        });
                    state.clicked.extend(clicked);
                },
                state,
            );
        harness.run_steps(3);
        harness
    }

    fn details(harness: &Harness<'_, State>) -> Option<egui::Rect> {
        let node = harness.query_by_label_contains("Details of");
        node.map(|node| node.rect())
    }

    #[test]
    fn both_views_show_every_entry() {
        for view in [ListView::List, ListView::Grid] {
            let harness = harness(view, 1000.0);
            for entry in groups().iter().flat_map(|group| &group.entries) {
                harness.get_by_role_and_label(Role::Button, &entry.title);
            }
        }
    }

    #[test]
    fn details_are_beside_the_list_if_there_is_space() {
        let harness = harness(ListView::List, 1000.0);
        let entry = harness.get_by_role_and_label(Role::Button, "a First");
        let entry = entry.rect();
        assert!(details(&harness).unwrap().left() > entry.right());
    }

    #[test]
    fn details_are_below_the_list_in_a_narrow_window() {
        let mut harness = harness(ListView::List, 500.0);
        assert!(details(&harness).is_none());
        harness.get_by_label("a First").click();
        harness.run_steps(3);
        let last = harness.get_by_label("c Second").rect();
        assert!(details(&harness).unwrap().top() > last.bottom());
    }

    #[test]
    fn cards_open_and_close_their_details() {
        let mut harness = harness(ListView::Grid, 1500.0);
        assert!(details(&harness).is_none());
        harness.get_by_label("b First").click();
        harness.run_steps(3);
        assert!(harness.query_by_label("Details of b First").is_some());
        harness.get_by_label("Close details").click();
        harness.run_steps(3);
        assert!(details(&harness).is_none());
    }

    #[test]
    fn cards_keep_their_place_when_details_open() {
        let mut harness = harness(ListView::Grid, 1500.0);
        let places = |harness: &Harness<'_, State>| {
            let titles = ["a First", "b First", "c First", "a Second"];
            titles.map(|title| harness.get_by_role_and_label(Role::Button, title).rect())
        };
        let before = places(&harness);
        assert!((before[2].top() - before[0].top()).abs() < 1.0);
        harness.get_by_label("b First").click();
        harness.run_steps(3);
        assert!(details(&harness).is_some());
        assert_eq!(places(&harness), before);
        harness.key_press(Key::Escape);
        harness.run_steps(3);
        assert!(details(&harness).is_none());
    }

    #[test]
    fn cards_have_the_same_width_in_every_window() {
        let widths = [600.0, 1000.0, 1300.0, 2000.0].map(|window| {
            let harness = harness(ListView::Grid, window);
            let card = harness.get_by_role_and_label(Role::Button, "a First");
            card.rect().width()
        });
        assert!(widths.iter().all(|width| (width - widths[0]).abs() < 1.0));
        // Unless there is less space.
        let harness = harness(ListView::Grid, 380.0);
        let card = harness.get_by_role_and_label(Role::Button, "a First");
        assert!(card.rect().right() <= 380.0);
    }

    #[test]
    fn cards_beside_each_other_have_the_same_height() {
        let harness = harness(ListView::Grid, 1500.0);
        let height = |title| {
            let card = harness.get_by_role_and_label(Role::Button, title);
            card.rect().height()
        };
        assert!((height("a First") - height("b First")).abs() < 1.0);
        assert!((height("c First") - height("b First")).abs() < 1.0);
    }

    #[test]
    fn button_on_a_card_works_without_opening_the_details() {
        let mut harness = harness(ListView::Grid, 1500.0);
        harness.get_by_label("Act on c Second").click();
        harness.run_steps(3);
        assert_eq!(harness.state().acted, ["c Second"]);
        assert!(details(&harness).is_none());
    }

    #[test]
    fn click_on_a_text_of_a_card_opens_the_details() {
        let mut harness = harness(ListView::Grid, 1500.0);
        let texts = harness.get_all_by_label_contains("More");
        texts.into_iter().next().unwrap().click();
        harness.run_steps(3);
        assert!(details(&harness).is_some());
    }

    #[test]
    fn switching_from_the_list_to_cards_opens_no_details() {
        let mut harness = harness(ListView::List, 1000.0);
        harness.get_by_label("b First").click();
        harness.run_steps(3);
        assert!(details(&harness).is_some());
        harness.state_mut().view = ListView::Grid;
        harness.run_steps(3);
        assert!(details(&harness).is_none());
    }

    #[test]
    fn arrow_keys_move_the_selection_across_groups() {
        let mut harness = harness(ListView::List, 1000.0);
        harness.get_by_label("c First").click();
        harness.get_by_label("c First").focus();
        harness.run_steps(3);
        harness.key_press(Key::ArrowDown);
        harness.run_steps(3);
        let selected = |harness: &Harness<'_, State>| harness.state().browser.selected.clone();
        assert_eq!(selected(&harness).as_deref(), Some("a Second"));
        harness.key_press(Key::ArrowUp);
        harness.run_steps(3);
        assert_eq!(selected(&harness).as_deref(), Some("c First"));
    }

    #[test]
    fn button_of_an_entry_does_not_select_it() {
        let mut harness = harness(ListView::List, 1000.0);
        harness.get_by_label("Use b First").click();
        harness.run_steps(3);
        assert_eq!(harness.state().clicked, ["b First"]);
        let selected = harness.state().browser.selected.as_deref();
        assert_eq!(selected, Some("a First"));
    }

    /// A window with this many entries, each with badges and buttons.
    fn long(view: ListView, count: usize, draws_everything: bool) -> Harness<'static, State> {
        let entry = |number: usize| Entry {
            id: format!("id {number}"),
            title: format!("Key {number}"),
            subtitle: format!("Ed25519 · person{number}@example.org"),
            badges: vec![
                Badge::new(Tone::Good, "Post-quantum", "why"),
                Badge::new(Tone::Warning, "No password", "why"),
            ],
            action: None,
        };
        let groups = [Group {
            title: String::new(),
            entries: (0..count).map(entry).collect(),
        }];
        let state = State {
            view,
            browser: Browser {
                long_from: draws_everything.then_some(usize::MAX),
                ..Browser::default()
            },
            ..State::default()
        };
        let mut harness = Harness::builder()
            .with_size([1300.0, 800.0])
            .with_context_setup(theme::install_fonts)
            .build_ui_state(
                move |ui, state: &mut State| {
                    let draw = |ui: &mut Ui, id: &str, _| {
                        card_actions(ui, |ui| {
                            for text in ["Copy public key", "Add to agent", "Delete"] {
                                if ui.button(text).clicked() {
                                    state.acted.push(id.to_owned());
                                }
                            }
                        });
                    };
                    state.browser.show(ui, state.view, &groups, draw);
                },
                state,
            );
        harness.run_steps(5);
        harness
    }

    fn titles_of(harness: &Harness<'_, State>) -> usize {
        let entries = harness.query_all_by_role(Role::Button);
        let titles = entries.filter_map(|node| node.accesskit_node().label());
        titles.filter(|title| title.starts_with("Key ")).count()
    }

    #[test]
    #[ignore = "measures the time, for people who want to know it"]
    fn time_of_a_frame_with_many_entries() {
        for view in [ListView::List, ListView::Grid] {
            for draws_everything in [true, false] {
                let mut harness = long(view, 2000, draws_everything);
                let mut times: Vec<_> = (0..15)
                    .map(|_| {
                        let start = std::time::Instant::now();
                        harness.step();
                        start.elapsed()
                    })
                    .collect();
                times.sort();
                let time = times[times.len() / 2];
                let line = format!("{view:?}, everything: {draws_everything}: {time:?}");
                crate::messages::tell(&line);
            }
        }
    }

    #[test]
    fn long_lists_name_every_entry_but_draw_only_some() {
        for view in [ListView::List, ListView::Grid] {
            let all = long(view, 300, true);
            let some = long(view, 300, false);
            assert_eq!(titles_of(&some), 300);
            // Nothing moves because of that.
            for title in ["Key 0", "Key 299"] {
                let place = |harness: &Harness<'_, State>| {
                    harness.get_by_role_and_label(Role::Button, title).rect()
                };
                let (all, some) = (place(&all), place(&some));
                assert!((all.min - some.min).length() < 1.0, "{all:?}, {some:?}");
                assert!((all.max - some.max).length() < 1.0, "{all:?}, {some:?}");
            }
        }
        let some = long(ListView::Grid, 300, false);
        let buttons = some.query_all_by_label("Add to agent").count();
        assert!(buttons > 3 && buttons < 100, "{buttons}");
    }

    #[test]
    fn far_entry_of_a_long_list_can_be_reached() {
        let mut harness = long(ListView::Grid, 300, false);
        let last = |harness: &Harness<'_, State>| {
            harness
                .get_by_role_and_label(Role::Button, "Key 299")
                .rect()
        };
        assert!(last(&harness).top() > 5000.0);
        let entry = harness.get_by_role_and_label(Role::Button, "Key 299");
        entry.focus();
        harness.run_steps(3);
        let entry = harness.get_by_role_and_label(Role::Button, "Key 299");
        assert!(entry.is_focused());
        entry.scroll_to_me();
        harness.run_steps(60);
        assert!(last(&harness).bottom() <= 800.0);
        assert!(
            harness
                .get_by_role_and_label(Role::Button, "Key 299")
                .is_focused()
        );
        // Its buttons are the next ones for the Tab key.
        harness.key_press(Key::Tab);
        harness.run_steps(3);
        harness.key_press(Key::Enter);
        harness.run_steps(3);
        assert_eq!(harness.state().acted, ["id 299"]);
    }

    #[test]
    fn control_keeps_the_focus_when_its_entry_scrolls_away() {
        let mut harness = long(ListView::Grid, 300, false);
        harness.key_press(Key::Tab);
        harness.run_steps(3);
        harness.key_press(Key::Tab);
        harness.run_steps(3);
        harness.hover_at(egui::pos2(400.0, 400.0));
        harness.event(egui::Event::MouseWheel {
            source: egui::MouseWheelSource::Wheel,
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -4000.0),
            phase: egui::TouchPhase::Move,
            modifiers: egui::Modifiers::NONE,
        });
        harness.run_steps(60);
        let first = harness.get_by_role_and_label(Role::Button, "Key 0").rect();
        assert!(first.bottom() < -1000.0, "{first:?}");
        harness.key_press(Key::Enter);
        harness.run_steps(3);
        assert_eq!(harness.state().acted, ["id 0"]);
    }

    #[test]
    fn tab_reaches_every_entry_of_a_long_list() {
        let mut harness = long(ListView::List, 120, false);
        for number in 0..120 {
            harness.key_press(Key::Tab);
            harness.run_steps(15);
            let title = format!("Key {number}");
            let entry = harness.get_by_role_and_label(Role::Button, &title);
            assert!(entry.is_focused(), "{title}");
            let place = entry.rect();
            assert!(place.top() >= 0.0 && place.bottom() <= 800.0, "{place:?}");
        }
    }
}
