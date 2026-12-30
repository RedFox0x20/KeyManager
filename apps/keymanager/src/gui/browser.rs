//! Entries as a list with the details of the selected one beside it, or as cards
//! that open their details in a dialog. Pages with keys, hosts, people or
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

/// From this width on, the details are beside the list and not below it.
const WIDE: f32 = 700.0;
/// Least width of a card in the grid.
const CARD: f32 = 230.0;
/// Width of the dialog with the details of a card, if the window has the space.
const DIALOG: f32 = 640.0;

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

/// Button on an entry that works without selecting it first.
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
    /// Fills the rest of the page. `details` draws the entry with an identifier.
    /// Returns the identifier of the entry whose button was clicked.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        view: ListView,
        groups: &[Group],
        details: impl FnOnce(&mut Ui, &str),
    ) -> Option<String> {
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
            return pane(ui, "entries", |ui| self.entries(ui, view, groups));
        };
        let entry = entry.clone();
        if view == ListView::Grid {
            // The cards keep the whole page, also while the details are open.
            let clicked = pane(ui, "entries", |ui| self.entries(ui, view, groups));
            if self.is_open {
                self.open_details(ui, &entry, details);
            }
            return clicked;
        }
        self.is_open = false;
        if !is_wide {
            return pane(ui, "entries", |ui| {
                let clicked = self.entries(ui, view, groups);
                let top = ui.cursor().min;
                show_details(ui, &entry, details);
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
            self.entries(ui, view, groups)
        });
        self.find_details = false;
        // Each entry keeps its own scroll position.
        pane(&mut ui_of(right), ("details", &entry.id), |ui| {
            show_details(ui, &entry, details);
        });
        clicked
    }

    /// Shows the details of a card above the page.
    fn open_details(&mut self, ui: &Ui, entry: &Entry, details: impl FnOnce(&mut Ui, &str)) {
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
            ui.push_id(&entry.id, |ui| details(ui, &entry.id));
            is_closed.inner
        });
        if dismissed || is_closed {
            self.is_open = false;
        }
    }

    fn entries(&mut self, ui: &mut Ui, view: ListView, groups: &[Group]) -> Option<String> {
        let mut clicked = None;
        let mut is_first = true;
        for group in groups.iter().filter(|group| !group.entries.is_empty()) {
            if !group.title.is_empty() {
                if !std::mem::take(&mut is_first) {
                    ui.add_space(ui.spacing().item_spacing.y);
                }
                description(ui, format!("{} ({})", group.title, group.entries.len()));
            }
            let columns = match view {
                ListView::List => 1,
                ListView::Grid => cards_in(ui.available_width(), ui.spacing().item_spacing.x),
            };
            // Cards beside each other have the same height.
            let has_badges = group.entries.iter().any(|entry| !entry.badges.is_empty());
            ui.scope(|ui| {
                if view == ListView::List {
                    ui.spacing_mut().item_spacing.y = 6.0;
                }
                for row in group.entries.chunks(columns) {
                    ui.columns(columns, |cells| {
                        for (cell, entry) in cells.iter_mut().zip(row) {
                            if self.entry(cell, entry, view, has_badges) {
                                clicked = Some(entry.id.clone());
                            }
                        }
                    });
                }
            });
        }
        self.move_selection(ui, groups);
        clicked
    }

    /// Draws one entry. Returns whether its button was clicked.
    fn entry(&mut self, ui: &mut Ui, entry: &Entry, view: ListView, has_badges: bool) -> bool {
        let is_current = self.selected.as_ref() == Some(&entry.id);
        // A card only stands out while its details are open.
        let is_selected = is_current && (view == ListView::List || self.is_open);
        let has_badges = has_badges && view == ListView::Grid;
        let builder = UiBuilder::new()
            .id_salt(("entry", &entry.id))
            .sense(Sense::click());
        let mut was_clicked = false;
        let shown = ui.scope_builder(builder, |ui| {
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
            Frame::new()
                .fill(fill)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(visuals.window_corner_radius)
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    was_clicked = contents(ui, entry, has_badges);
                });
        });
        let response = shown.response;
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
        was_clicked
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
fn show_details(ui: &mut Ui, entry: &Entry, details: impl FnOnce(&mut Ui, &str)) {
    card_frame(ui, |ui| {
        section_title(ui, &entry.title);
        ui.push_id(&entry.id, |ui| details(ui, &entry.id));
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

/// How many cards fit beside each other.
fn cards_in(width: f32, gap: f32) -> usize {
    let mut number = 1;
    let mut used = CARD;
    while used + gap + CARD <= width {
        used += gap + CARD;
        number += 1;
    }
    number
}

/// Text on one line, cut off where the space ends. Screen readers get it from
/// the entry.
fn line(ui: &mut Ui, text: RichText) {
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

/// Draws what is on an entry. Returns whether its button was clicked.
fn contents(ui: &mut Ui, entry: &Entry, has_badges: bool) -> bool {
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
            line(ui, item_text(&entry.title));
            if !entry.subtitle.is_empty() {
                let text = RichText::new(&entry.subtitle);
                line(ui, text.text_style(theme::description_style()).weak());
            }
        });
        if let Some(action) = &entry.action {
            was_clicked = icon_button(ui, action.symbol, &action.name, action.enabled).clicked();
        }
    });
    if has_badges || !entry.badges.is_empty() {
        // Only the badges decide how high their line is.
        ui.spacing_mut().interact_size.y = TextStyle::Small.resolve(ui.style()).size + 9.0;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for about in &entry.badges {
                badge(ui, about.tone, &about.text).on_hover_text(&about.explanation);
            }
        });
    }
    was_clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[derive(Default)]
    struct State {
        browser: Browser,
        view: ListView,
        clicked: Vec<String>,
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
                    let clicked = state.browser.show(ui, state.view, &groups(), |ui, id| {
                        ui.label(format!("Details of {id}"));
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
        let mut harness = harness(ListView::Grid, 1000.0);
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
        let mut harness = harness(ListView::Grid, 800.0);
        let places = |harness: &Harness<'_, State>| {
            let titles = ["a First", "b First", "c First", "a Second"];
            titles.map(|title| harness.get_by_role_and_label(Role::Button, title).rect())
        };
        let before = places(&harness);
        // Three beside each other use the whole width.
        assert!(before[2].right() > 750.0);
        harness.get_by_label("b First").click();
        harness.run_steps(3);
        assert!(details(&harness).is_some());
        assert_eq!(places(&harness), before);
        harness.key_press(Key::Escape);
        harness.run_steps(3);
        assert!(details(&harness).is_none());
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
}
