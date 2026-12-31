//! Colours, spacing and fonts, derived from the user's appearance settings.

use egui::{Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Theme, Visuals};
use km_core::algorithm::Strength;
use km_core::settings::{Appearance, Density, ThemeMode};

/// Neutral colours of one theme, from the window background upwards.
struct Palette {
    window: Color32,
    panel: Color32,
    card: Color32,
    hover: Color32,
    border: Color32,
    /// Outline of buttons, fields and boxes to tick.
    control: Color32,
    text: Color32,
    muted: Color32,
    warning: Color32,
    error: Color32,
}

const DARK: Palette = Palette {
    window: Color32::from_rgb(17, 19, 26),
    panel: Color32::from_rgb(22, 25, 34),
    card: Color32::from_rgb(30, 34, 46),
    hover: Color32::from_rgb(41, 46, 62),
    border: Color32::from_rgb(48, 54, 72),
    control: Color32::from_rgb(104, 113, 140),
    text: Color32::from_rgb(226, 230, 240),
    muted: Color32::from_rgb(160, 168, 188),
    warning: Color32::from_rgb(245, 190, 100),
    error: Color32::from_rgb(255, 128, 128),
};

const LIGHT: Palette = Palette {
    window: Color32::from_rgb(240, 242, 247),
    panel: Color32::from_rgb(248, 249, 252),
    card: Color32::from_rgb(255, 255, 255),
    hover: Color32::from_rgb(228, 232, 242),
    border: Color32::from_rgb(212, 217, 230),
    control: Color32::from_rgb(128, 136, 158),
    text: Color32::from_rgb(30, 34, 46),
    muted: Color32::from_rgb(88, 96, 117),
    warning: Color32::from_rgb(124, 62, 0),
    error: Color32::from_rgb(180, 20, 32),
};

const fn palette(dark: bool) -> &'static Palette {
    if dark { &DARK } else { &LIGHT }
}

/// Font for headings.
pub fn heading_family() -> FontFamily {
    FontFamily::Name("heading".into())
}

/// Title of a card or a pane.
pub fn section_style() -> TextStyle {
    TextStyle::Name("section".into())
}

/// Title of an entry, or of a part of a card.
pub fn item_style() -> TextStyle {
    TextStyle::Name("item".into())
}

/// Explanations and hints, which are also muted.
pub fn description_style() -> TextStyle {
    TextStyle::Name("description".into())
}

/// Installs the fonts and the levels of text. Call this once, before the first
/// frame: that one would not know the levels otherwise.
///
/// The toolkit's own font is thin and hard to read at small sizes. It stays as
/// a fallback for characters that Inter lacks.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    let fallbacks = fonts.families.get(&FontFamily::Proportional).cloned();
    let fallbacks = fallbacks.unwrap_or_default();
    let medium: &[u8] = include_bytes!("../../assets/fonts/Inter-Medium.ttf");
    let semi_bold: &[u8] = include_bytes!("../../assets/fonts/Inter-SemiBold.ttf");
    for (name, data, family) in [
        ("inter-medium", medium, FontFamily::Proportional),
        ("inter-semi-bold", semi_bold, heading_family()),
    ] {
        let data = egui::FontData::from_static(data);
        fonts.font_data.insert(name.to_owned(), data.into());
        let mut order = vec![name.to_owned()];
        order.extend(fallbacks.iter().cloned());
        fonts.families.insert(family, order);
    }
    ctx.set_fonts(fonts);
    apply(ctx, &Appearance::default());
}

/// Applies the appearance settings to the whole window.
pub fn apply(ctx: &egui::Context, appearance: &Appearance) {
    ctx.set_theme(match appearance.theme {
        ThemeMode::System => egui::ThemePreference::System,
        ThemeMode::Light => egui::ThemePreference::Light,
        ThemeMode::Dark => egui::ThemePreference::Dark,
    });
    for theme in [Theme::Dark, Theme::Light] {
        ctx.set_visuals_of(theme, visuals(theme == Theme::Dark, appearance));
    }
    ctx.all_styles_mut(|style| {
        let spacing = &mut style.spacing;
        (
            spacing.item_spacing,
            spacing.button_padding,
            spacing.interact_size.y,
        ) = match appearance.density {
            Density::Comfortable => (egui::vec2(10.0, 12.0), egui::vec2(12.0, 7.0), 30.0),
            Density::Compact => (egui::vec2(8.0, 6.0), egui::vec2(8.0, 3.0), 22.0),
        };
        let size = appearance.font_size;
        style.text_styles = [
            (TextStyle::Small, size * 0.86, FontFamily::Proportional),
            (TextStyle::Body, size, FontFamily::Proportional),
            (TextStyle::Button, size, FontFamily::Proportional),
            (TextStyle::Heading, size * 1.7, heading_family()),
            (section_style(), size * 1.25, heading_family()),
            (item_style(), size, heading_family()),
            (description_style(), size * 0.92, FontFamily::Proportional),
            (TextStyle::Monospace, size * 0.95, FontFamily::Monospace),
        ]
        .into_iter()
        .map(|(style, size, family)| (style, FontId::new(size, family)))
        .collect();
    });
}

/// The accent colour chosen by the user.
pub fn accent(appearance: &Appearance) -> Color32 {
    let [r, g, b] = appearance.accent;
    Color32::from_rgb(r, g, b)
}

/// Relative luminance as defined by WCAG 2.
fn luminance(color: Color32) -> f32 {
    let channel = |value: u8| {
        let value = f32::from(value) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
}

/// Contrast between two colours as defined by WCAG 2, from 1 to 21.
pub fn contrast(a: Color32, b: Color32) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Contrast that symbols and borders need, according to WCAG 2.
pub const ENOUGH_CONTRAST: f32 = 3.0;

/// Lowest contrast between a colour and the backgrounds of one theme.
pub fn contrast_in_theme(color: Color32, dark: bool) -> f32 {
    let colors = palette(dark);
    [colors.window, colors.panel, colors.card]
        .into_iter()
        .map(|background| contrast(color, background))
        .fold(f32::INFINITY, f32::min)
}

/// The most similar shade of a colour that is easy to see in light and dark.
pub fn readable_shade(color: Color32) -> Color32 {
    let fits = |color| {
        contrast_in_theme(color, true) >= ENOUGH_CONTRAST
            && contrast_in_theme(color, false) >= ENOUGH_CONTRAST
    };
    let mixes = (0..=100_u8).flat_map(|percent| {
        let share = f32::from(percent) / 100.0;
        [Color32::BLACK, Color32::WHITE].map(|end| color.lerp_to_gamma(end, share))
    });
    mixes.into_iter().find(|&mix| fits(mix)).unwrap_or(color)
}

/// Black or white, whichever is easier to read on `background`.
pub fn readable_on(background: Color32) -> Color32 {
    // At this luminance the contrast with black and with white is the same.
    if luminance(background) > 0.179 {
        Color32::BLACK
    } else {
        Color32::WHITE
    }
}

/// Draws a frame around the control that has the keyboard focus. The colour of
/// text stands out from every background and accent colour. A text field that got the
/// focus in another way, such as by opening a dialog, only has a border in the accent
/// colour, because the cursor is in it.
pub fn show_focus(ctx: &egui::Context) {
    let (focused, direction) = ctx.memory(|memory| (memory.focused(), memory.focused_via()));
    let by_keyboard = direction.is_some_and(|direction| direction != egui::FocusDirection::None);
    let Some(control) = focused
        .filter(|id| by_keyboard || egui::text_edit::TextEditState::load(ctx, *id).is_some())
        .and_then(|id| ctx.read_response(id))
    else {
        return;
    };
    let style = ctx.global_style();
    let visuals = &style.visuals;
    let (stroke, side) = if by_keyboard {
        let stroke = Stroke::new(2.0, visuals.strong_text_color());
        (stroke, egui::StrokeKind::Outside)
    } else {
        let stroke = Stroke::new(1.5, visuals.widgets.active.bg_stroke.color);
        (stroke, egui::StrokeKind::Inside)
    };
    let visible = control.interact_rect.expand(3.0);
    ctx.layer_painter(control.layer_id)
        .with_clip_rect(visible)
        .rect_stroke(
            control.rect,
            visuals.widgets.inactive.corner_radius,
            stroke,
            side,
        );
}

fn visuals(dark: bool, appearance: &Appearance) -> Visuals {
    let colors = palette(dark);
    let accent = accent(appearance);
    let radius = CornerRadius::same(appearance.corner_radius);
    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = colors.window;
    visuals.window_fill = colors.panel;
    visuals.window_stroke = Stroke::new(1.0, colors.border);
    visuals.window_corner_radius = radius;
    visuals.menu_corner_radius = radius;
    visuals.extreme_bg_color = colors.window;
    visuals.faint_bg_color = colors.card;
    visuals.weak_text_color = Some(colors.muted);
    visuals.warn_fg_color = colors.warning;
    visuals.error_fg_color = colors.error;
    visuals.hyperlink_color = accent;
    visuals.selection.bg_fill = accent;
    visuals.selection.stroke = Stroke::new(1.0, readable_on(accent));
    visuals.slider_trailing_fill = true;

    let widgets = &mut visuals.widgets;
    for (widget, fill, border) in [
        (&mut widgets.noninteractive, colors.panel, colors.border),
        (&mut widgets.inactive, colors.card, colors.control),
        (&mut widgets.hovered, colors.hover, accent),
        (&mut widgets.active, colors.hover, accent),
        (&mut widgets.open, colors.hover, colors.control),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0, border);
        widget.fg_stroke = Stroke::new(1.0, colors.text);
        widget.corner_radius = radius;
        widget.expansion = 0.0;
    }
    visuals
}

/// Background of a card.
pub fn card_fill(visuals: &Visuals) -> Color32 {
    palette(visuals.dark_mode).card
}

/// What a colour tells the user. Text or a symbol always says the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Good,
    Info,
    Warning,
    Error,
}

impl From<Strength> for Tone {
    fn from(strength: Strength) -> Self {
        match strength {
            Strength::PostQuantum => Self::Good,
            Strength::Hybrid => Self::Info,
            Strength::Classical => Self::Warning,
        }
    }
}

/// Colours of text and background for a badge or a message.
pub fn tone_colors(tone: Tone, visuals: &Visuals) -> (Color32, Color32) {
    let colors = palette(visuals.dark_mode);
    let pick = |dark: [u8; 3], light: [u8; 3]| {
        let [r, g, b] = if visuals.dark_mode { dark } else { light };
        Color32::from_rgb(r, g, b)
    };
    let text = match tone {
        Tone::Neutral => colors.muted,
        Tone::Good => pick([94, 224, 160], [14, 104, 62]),
        Tone::Info => pick([120, 200, 255], [10, 88, 146]),
        Tone::Warning => colors.warning,
        Tone::Error => colors.error,
    };
    (text, text.gamma_multiply(0.14))
}

/// Background of the selected entry of a list.
pub fn selected_fill(visuals: &Visuals) -> Color32 {
    let share = if visuals.dark_mode { 0.22 } else { 0.14 };
    card_fill(visuals).lerp_to_gamma(visuals.selection.bg_fill, share)
}

/// Background of an entry below the pointer.
pub fn hover_fill(visuals: &Visuals) -> Color32 {
    palette(visuals.dark_mode).hover
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_on_a_light_accent_is_black() {
        assert_eq!(readable_on(Color32::from_rgb(250, 220, 90)), Color32::BLACK);
    }

    #[test]
    fn text_on_a_dark_accent_is_white() {
        assert_eq!(readable_on(Color32::from_rgb(30, 40, 120)), Color32::WHITE);
    }

    #[test]
    fn black_and_white_have_the_highest_contrast() {
        assert!((contrast(Color32::BLACK, Color32::WHITE) - 21.0).abs() < 0.01);
    }

    #[test]
    fn suggested_shades_are_visible_in_both_themes() {
        for (r, g, b) in [
            (255, 255, 0),
            (0, 0, 60),
            (255, 255, 255),
            (0, 0, 0),
            (9, 200, 90),
        ] {
            let shade = readable_shade(Color32::from_rgb(r, g, b));
            for dark in [true, false] {
                let contrast = contrast_in_theme(shade, dark);
                assert!(contrast >= ENOUGH_CONTRAST, "{shade:?}: {contrast}");
            }
        }
    }

    #[test]
    fn usual_accent_needs_no_change() {
        let usual = accent(&Appearance::default());
        assert_eq!(readable_shade(usual), usual);
    }

    #[test]
    fn text_is_readable_in_both_themes() {
        for colors in [&DARK, &LIGHT] {
            for background in [colors.window, colors.panel, colors.card] {
                assert!(contrast(colors.text, background) >= 7.0);
                // Thin orange text looks paler than its contrast says.
                assert!(contrast(colors.warning, background) >= 7.0);
                for text in [colors.muted, colors.warning, colors.error] {
                    assert!(contrast(text, background) >= 4.5);
                }
            }
        }
    }

    #[test]
    fn controls_have_a_visible_outline() {
        for colors in [&DARK, &LIGHT] {
            for background in [colors.window, colors.panel, colors.card] {
                assert!(contrast(colors.control, background) >= ENOUGH_CONTRAST);
            }
        }
    }

    #[test]
    fn field_with_the_cursor_has_a_border_in_the_accent_colour() {
        let draw = |ui: &mut egui::Ui, text: &mut String| {
            apply(ui.ctx(), &Appearance::default());
            let label = ui.label("Name");
            let field = ui.text_edit_singleline(text).labelled_by(label.id);
            if text.is_empty() {
                field.request_focus();
                "x".clone_into(text);
            }
            show_focus(ui.ctx());
        };
        let mut harness = egui_kittest::Harness::new_ui_state(draw, String::new());
        harness.run_steps(3);
        let visuals = &harness.ctx.global_style().visuals;
        let expected = Stroke::new(1.5, visuals.widgets.active.bg_stroke.color);
        assert_eq!(expected.color, accent(&Appearance::default()));
        let mut shapes = harness.output().shapes.iter();
        assert!(shapes.any(
            |shape| matches!(&shape.shape, egui::Shape::Rect(rect) if rect.stroke == expected)
        ));
    }

    #[test]
    fn badges_are_readable_in_both_themes() {
        for visuals in [Visuals::dark(), Visuals::light()] {
            let colors = palette(visuals.dark_mode);
            for tone in [
                Tone::Neutral,
                Tone::Good,
                Tone::Info,
                Tone::Warning,
                Tone::Error,
            ] {
                let (text, fill) = tone_colors(tone, &visuals);
                for background in [colors.window, colors.panel, colors.card] {
                    let contrast = contrast(text, background.blend(fill));
                    assert!(contrast >= 4.5, "{tone:?}: {contrast}");
                }
            }
        }
    }

    #[test]
    fn text_on_the_selected_entry_is_readable() {
        for dark in [true, false] {
            let visuals = visuals(dark, &Appearance::default());
            let colors = palette(dark);
            for fill in [selected_fill(&visuals), hover_fill(&visuals)] {
                assert!(contrast(colors.text, fill) >= 7.0);
                assert!(contrast(colors.muted, fill) >= 4.5);
            }
        }
    }

    #[test]
    fn every_level_of_text_looks_different() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        apply(&ctx, &Appearance::default());
        for theme in [Theme::Dark, Theme::Light] {
            let style = ctx.style_of(theme);
            let levels = [
                TextStyle::Heading,
                section_style(),
                item_style(),
                TextStyle::Body,
                description_style(),
            ];
            let fonts = levels.map(|level| level.resolve(&style));
            for (index, font) in fonts.iter().enumerate() {
                assert!(!fonts[..index].contains(font), "{theme:?}: {font:?}");
            }
            assert_ne!(style.visuals.weak_text_color(), style.visuals.text_color());
        }
    }

    #[test]
    fn text_fonts_do_not_replace_icons() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        let icons = FontFamily::Name("phosphor".into());
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let shape = |icon: char, family: &FontFamily| {
                let font = FontId::new(14.0, family.clone());
                let galley = ui
                    .painter()
                    .layout_no_wrap(icon.into(), font, Color32::WHITE);
                galley.mesh_bounds.size()
            };
            let icon_font = FontId::new(14.0, icons.clone());
            let mut checked = 0;
            for icon in '\u{e000}'..='\u{f8ff}' {
                if !ctx.fonts_mut(|fonts| fonts.has_glyph(&icon_font, icon)) {
                    continue;
                }
                let expected = shape(icon, &icons);
                if !expected.is_finite() {
                    continue; // A blank glyph.
                }
                checked += 1;
                for family in [FontFamily::Proportional, heading_family()] {
                    let difference = (shape(icon, &family) - expected).abs();
                    // Glyphs are placed on fractions of a pixel.
                    assert!(difference.max_elem() <= 1.0, "{icon:?} in {family}");
                }
            }
            assert!(checked > 1000, "only {checked} icons found");
        });
        output.textures_delta.clear();
    }
}
