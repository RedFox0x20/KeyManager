//! The sidebar: names of all sections, which the user can move and hide.

use super::App;
use crate::gui::logo;
use crate::gui::pages::{Group, Page, move_page};
use crate::gui::theme;
use crate::gui::widgets::{follow_focus, waited, working};
use crate::gui::worker;
use egui::accesskit::Role;
use egui::containers::menu::menu_style;
use egui::{
    Align, Button, CollapsingHeader, CursorIcon, FontId, Id, Key, Layout, Modifiers, PointerButton,
    Popup, Rect, Response, RichText, Sense, SetOpenCommand, Stroke, Ui, UiBuilder,
};
use egui_phosphor::regular as icon;
use km_core::settings::{Appearance, Sidebar};
use std::time::Duration;

/// Work that ends sooner is not worth a line in the sidebar, which would only flicker.
const BRIEF: Duration = Duration::from_secs(1);

/// The sections of the sidebar from top to bottom.
pub(super) fn visible_pages(sidebar: &Sidebar) -> Vec<Page> {
    let pages = Group::ALL.iter().flat_map(|group| group.pages(sidebar));
    pages.filter(|page| page.is_visible(sidebar)).collect()
}

fn group_label(title: impl Into<String>) -> RichText {
    RichText::new(title).small().weak()
}

pub(super) fn section_label(page: Page) -> String {
    format!("{}  {}", page.icon(), page.title())
}

const NAME: &str = "Key Manager";
/// Follows the name of a section with unsaved changes.
const UNSAVED: &str = " *";

fn name_font(appearance: &Appearance) -> FontId {
    FontId::new(appearance.font_size * 1.15, theme::heading_family())
}

/// Width and height of the icon in the sidebar.
fn icon_size(appearance: &Appearance) -> f32 {
    appearance.font_size * 2.0
}

/// Width at which every line of the sidebar fits, in the current text size.
pub(super) fn sidebar_width(ui: &Ui, appearance: &Appearance) -> f32 {
    let width = |text: String, font| {
        let color = egui::Color32::PLACEHOLDER;
        ui.painter().layout_no_wrap(text, font, color).size().x
    };
    let body = egui::TextStyle::Button.resolve(ui.style());
    let sections = Page::ALL
        .iter()
        .map(|&page| width(section_label(page) + UNSAVED, body.clone()))
        .fold(0.0, f32::max);
    let small = egui::TextStyle::Small.resolve(ui.style());
    let groups = Group::ALL
        .iter()
        .map(|&group| {
            let title = format!("{}  {}{UNSAVED}", icon::CARET_DOWN, group.title());
            width(title, small.clone())
        })
        .fold(0.0, f32::max);
    let logo = icon_size(appearance)
        + appearance.font_size * 0.5
        + width(NAME.to_owned(), name_font(appearance));
    let margin = egui::Frame::side_top_panel(ui.style())
        .total_margin()
        .sum()
        .x;
    // One point more, so that rounding cannot break a line.
    let sections = sections.max(groups) + 2.0 * ui.spacing().button_padding.x;
    // The scroll bar must not cover the names either.
    let bar = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_outer_margin;
    (sections + bar).max(logo).ceil() + margin + 1.0
}

/// Icon and name of the application, centred on the widest section below.
fn title(ui: &mut Ui, appearance: &Appearance) {
    let painter = ui.painter().clone();
    let layout = |text: String, font, color| painter.layout_no_wrap(text, font, color);
    let color = ui.visuals().strong_text_color();
    let name_font = name_font(appearance);
    let name = layout(NAME.to_owned(), name_font.clone(), color);
    // Line boxes include empty space, so go by what is visible. Capitals decide
    // about the middle of the text; the tails of `y` and `g` would lower it.
    let capital = layout("K".to_owned(), name_font, color).mesh_bounds;

    let gap = appearance.font_size * 0.5;
    let icon_size = icon_size(appearance);
    let width = icon_size + gap + name.size().x;
    let height = icon_size.max(name.size().y);
    let (area, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::hover(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, NAME));

    let body = egui::TextStyle::Button.resolve(ui.style());
    let widest = Page::ALL
        .iter()
        .map(|&page| layout(section_label(page), body.clone(), color).size().x)
        .fold(0.0, f32::max);
    let middle = area.left() + ui.spacing().button_padding.x + widest / 2.0;
    let left = (middle - width / 2.0).max(area.left());
    let centre = area.center().y;
    let icon_centre = egui::pos2(left + icon_size / 2.0, centre);
    let icon_area = egui::Rect::from_center_size(icon_centre, egui::Vec2::splat(icon_size));
    let name_pos = egui::pos2(left + icon_size + gap, centre - capital.center().y);
    logo::paint(ui.painter(), icon_area, appearance.icon);
    ui.painter().galley(name_pos, name, color);
}

/// What the user asked for in the sidebar.
#[derive(Clone, Copy)]
enum Request {
    Open(Page),
    /// Moves a section to this place among the visible ones of its group.
    Move(Page, usize),
    Hide(Page),
    Show(Page),
    /// Folds a group, or unfolds it.
    Fold(Group),
    Restore,
}

/// Where a section is in the sidebar.
#[derive(Clone, Copy)]
enum Place {
    /// Its place in its group, and how many sections that shows.
    InGroup(usize, usize),
    Hidden,
}

/// Keyboard focus around the menu of a section.
#[derive(Default)]
pub(super) struct MenuFocus {
    /// Whether the first entry of an open menu gets the focus.
    enter: bool,
    /// The section that gets the focus once no menu is open any more.
    back_to: Option<Page>,
}

/// The place of the pointer between the entries of a group, from 0 for above
/// the first one.
fn gap_at(entries: &[Rect], y: f32) -> usize {
    let above = entries.iter().filter(|entry| entry.center().y < y);
    above.count()
}

/// Shows where a section lands when the user lets go.
fn landing_line(ui: &Ui, entries: &[Rect], gap: usize) {
    let half = ui.spacing().item_spacing.y / 2.0;
    let y = match (entries.get(gap), entries.last()) {
        (Some(below), _) => below.top() - half,
        (None, Some(last)) => last.bottom() + half,
        (None, None) => return,
    };
    let area = entries[0];
    let stroke = Stroke::new(2.0, ui.visuals().strong_text_color());
    ui.painter().hline(area.x_range(), y, stroke);
}

impl App {
    pub(super) fn sidebar(&mut self, ui: &mut Ui) {
        ui.add_space(16.0);
        title(ui, &self.content.shared.settings.appearance);
        ui.add_space(16.0);

        // On every page, because the user can go to another one while something runs.
        if worker::is_acting(ui.ctx()) && !worker::is_asking(ui.ctx()) {
            if waited(ui.ctx(), "in the background") >= BRIEF {
                egui::Panel::bottom("in-background").show(ui, |ui| working(ui, "Working"));
            }
            ui.ctx().request_repaint_after(BRIEF);
        }

        let mut request = None;
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
                    for &group in Group::ALL {
                        self.group(ui, group, &mut request);
                    }
                    self.hidden_sections(ui, &mut request);
                    follow_focus(ui);
                });
            });
        if let Some(request) = request {
            self.carry_out(request);
            ui.ctx().request_repaint();
        }
    }

    fn carry_out(&mut self, request: Request) {
        let shared = &mut self.content.shared;
        let sidebar = &mut shared.settings.sidebar;
        match request {
            Request::Open(page) => self.show_page(page),
            Request::Move(page, place) => move_page(sidebar, page, place),
            Request::Hide(page) => {
                let pages = visible_pages(sidebar);
                let at = pages.iter().position(|other| *other == page);
                sidebar.hidden.insert(page.id().to_owned());
                // Its entry goes, so the keyboard continues with a neighbour.
                if self.menu_focus.back_to.is_some() {
                    let next =
                        at.and_then(|at| pages.get(at + 1).or(pages.get(at.checked_sub(1)?)));
                    self.menu_focus.back_to = next.copied();
                }
                let text = format!("{} is now below Hidden in the sidebar.", page.title());
                shared.notices.success(text);
            }
            Request::Show(page) => {
                sidebar.hidden.remove(page.id());
            }
            Request::Fold(group) => {
                if !sidebar.collapsed.remove(group.id()) {
                    sidebar.collapsed.insert(group.id().to_owned());
                }
            }
            Request::Restore => sidebar.clone_from(&shared.usual_settings.sidebar),
        }
    }

    fn group(&mut self, ui: &mut Ui, group: Group, request: &mut Option<Request>) {
        let sidebar = &self.content.shared.settings.sidebar;
        let mut pages = group.pages(sidebar);
        pages.retain(|page| page.is_visible(sidebar));
        if pages.is_empty() {
            return;
        }
        let is_open = !group.is_collapsed(sidebar);
        ui.add_space(6.0);
        if self.group_title(ui, group, &pages, is_open).clicked() {
            *request = Some(Request::Fold(group));
        }
        if !is_open {
            return;
        }
        let mut areas = Vec::new();
        let mut moved = None;
        for (index, &page) in pages.iter().enumerate() {
            let place = Place::InGroup(index, pages.len());
            let entry = self.entry(ui, page, place, request);
            areas.push(entry.rect);
            let button = PointerButton::Primary;
            // Escape ends dragging without letting go, and then nothing moves.
            let dropped = entry.drag_stopped_by(button);
            if (entry.dragged_by(button) || dropped)
                && let Some(pointer) = entry.interact_pointer_pos()
            {
                moved = Some((index, pointer, dropped));
            }
        }
        let Some((from, pointer, dropped)) = moved else {
            return;
        };
        let gap = gap_at(&areas, pointer.y);
        if dropped {
            // The section itself leaves its place.
            let place = if gap > from { gap - 1 } else { gap };
            if place != from {
                *request = Some(Request::Move(pages[from], place));
            }
            return;
        }
        ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
        landing_line(ui, &areas, gap);
        // In a low window, the rest of the group can be out of sight.
        let group = areas
            .iter()
            .fold(Rect::NOTHING, |all, area| all.union(*area));
        let y = pointer.y.clamp(group.top(), group.bottom());
        let near = Rect::from_center_size(egui::pos2(group.center().x, y), egui::Vec2::splat(40.0));
        ui.scroll_to_rect(near, None);
    }

    /// The title of a group, which folds it. While it is folded, it tells what the
    /// sections in it would show.
    fn group_title(&self, ui: &mut Ui, group: Group, pages: &[Page], is_open: bool) -> Response {
        let arrow = if is_open {
            icon::CARET_DOWN
        } else {
            icon::CARET_RIGHT
        };
        let is_unsaved = |page: &Page| self.content.has_unsaved_changes(*page);
        let marker = if !is_open && pages.iter().any(is_unsaved) {
            UNSAVED
        } else {
            ""
        };
        let mut text = group_label(format!("{arrow}  {}{marker}", group.title()));
        if !is_open && pages.contains(&self.page) {
            text = text.color(ui.visuals().strong_text_color());
        }
        let scope = UiBuilder::new().scope_id(Id::unique(("group", group.id())));
        let title = ui.scope_builder(scope, |ui| {
            // Lower than the sections, in line with their icons.
            ui.spacing_mut().button_padding.y = 2.0;
            ui.spacing_mut().interact_size.y = 0.0;
            ui.add(Button::selectable(false, text))
        });
        let title = title.inner;
        ui.ctx().accesskit_node_builder(title.id, |node| {
            // Groups and sections can have the same name.
            node.set_role(Role::DisclosureTriangle);
            node.set_expanded(is_open);
        });
        title
    }

    /// The sections that the user has hidden, folded at the end.
    fn hidden_sections(&mut self, ui: &mut Ui, request: &mut Option<Request>) {
        let sidebar = &self.content.shared.settings.sidebar;
        let pages = Group::ALL.iter().flat_map(|group| group.pages(sidebar));
        let hidden: Vec<_> = pages.filter(|page| !page.is_visible(sidebar)).collect();
        if hidden.is_empty() {
            return;
        }
        ui.add_space(6.0);
        let shown = CollapsingHeader::new(group_label(format!("Hidden ({})", hidden.len())))
            .id_salt("hidden-sections")
            .show_unindented(ui, |ui| {
                ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
                    for page in hidden {
                        self.entry(ui, page, Place::Hidden, request);
                    }
                });
            });
        // It unfolds at the end, where it would be out of sight.
        if let Some(body) = &shown.body_response
            && !shown.fully_open()
        {
            ui.scroll_to_rect(body.rect, None);
        }
    }

    fn entry(
        &mut self,
        ui: &mut Ui,
        page: Page,
        place: Place,
        request: &mut Option<Request>,
    ) -> Response {
        let unsaved = self.content.has_unsaved_changes(page);
        let marker = if unsaved { UNSAVED } else { "" };
        let text = section_label(page) + marker;
        // On a touch screen, the same movement scrolls the sidebar.
        let can_drag =
            matches!(place, Place::InGroup(..)) && !ui.input(egui::InputState::has_touch_screen);
        let sense = if can_drag {
            Sense::click_and_drag()
        } else {
            Sense::click()
        };
        let button = Button::selectable(self.page == page, text).sense(sense);
        // The focus stays with a section that moves, so its place must not count.
        let scope = UiBuilder::new().scope_id(Id::unique(("section", page.id())));
        let entry = ui.scope_builder(scope, |ui| ui.add(button)).inner;
        if self.page == page && self.shown_in_sidebar.replace(page) != Some(page) {
            entry.scroll_to_me(None);
        }
        if entry.clicked() {
            *request = Some(Request::Open(page));
        }
        self.menu(ui, &entry, page, place, request);
        entry
    }

    /// The menu of a section, for a right click or the keyboard.
    fn menu(
        &mut self,
        ui: &Ui,
        entry: &Response,
        page: Page,
        place: Place,
        request: &mut Option<Request>,
    ) {
        let by_keyboard = entry.has_focus()
            && ui.input_mut(|input| {
                input.consume_key(Modifiers::SHIFT, Key::F10)
                    || input.consume_key(Modifiers::NONE, Key::Menu)
            });
        let mut popup = Popup::context_menu(entry);
        if by_keyboard {
            popup = popup.open_memory(SetOpenCommand::Bool(true));
            self.menu_focus = MenuFocus {
                enter: true,
                back_to: Some(page),
            };
        }
        let id = popup.get_id();
        // Only a click has a position.
        if by_keyboard || Popup::position_of_id(ui.ctx(), id).is_none() {
            popup = popup.anchor(entry);
        }
        let padding = ui.spacing().button_padding;
        popup
            .style(move |style: &mut egui::Style| {
                menu_style(style);
                style.spacing.button_padding = padding;
                style.spacing.item_spacing.y = 2.0;
            })
            .show(|ui| {
                let chosen = self.menu_entries(ui, page, place);
                if chosen.is_some() {
                    *request = chosen;
                    ui.close();
                }
            });
        // What was chosen can move the entry or hide it, so that goes first.
        let is_done = request.is_none() && !Popup::is_id_open(ui.ctx(), id);
        if self.menu_focus.back_to == Some(page) && is_done {
            self.menu_focus = MenuFocus::default();
            entry.request_focus();
        }
    }

    fn menu_entries(&mut self, ui: &mut Ui, page: Page, place: Place) -> Option<Request> {
        let shared = &self.content.shared;
        let is_changed = shared.settings.sidebar != shared.usual_settings.sidebar;
        let mut chosen = None;
        let mut first = None;
        let mut line = |ui: &mut Ui, text: &str, request: Option<Request>| {
            let response = ui.add_enabled(request.is_some(), Button::new(text));
            if request.is_some() {
                first.get_or_insert(response.id);
            }
            if response.clicked() {
                chosen = request;
            }
            response
        };
        match place {
            Place::InGroup(index, count) => {
                let up = index.checked_sub(1).map(|to| Request::Move(page, to));
                line(ui, "Move up", up);
                let down = (index + 1 < count).then(|| Request::Move(page, index + 1));
                line(ui, "Move down", down);
                let hide = (page != Page::Settings).then_some(Request::Hide(page));
                line(ui, "Hide", hide).on_disabled_hover_text("The settings are always visible.");
            }
            Place::Hidden => {
                line(ui, "Show", Some(Request::Show(page)));
            }
        }
        ui.separator();
        let restore = is_changed.then_some(Request::Restore);
        line(ui, "Restore usual sidebar", restore);
        // The menu is measured in its first frame, and cannot have the focus yet.
        if self.menu_focus.enter && !ui.is_sizing_pass() {
            self.menu_focus.enter = false;
            if let Some(first) = first {
                ui.memory_mut(|memory| memory.request_focus(first));
            }
        }
        chosen
    }
}
