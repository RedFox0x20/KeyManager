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
    text: Color32,
    muted: Color32,
}

const DARK: Palette = Palette {
    window: Color32::from_rgb(17, 19, 26),
    panel: Color32::from_rgb(22, 25, 34),
    card: Color32::from_rgb(30, 34, 46),
    hover: Color32::from_rgb(41, 46, 62),
    border: Color32::from_rgb(48, 54, 72),
    text: Color32::from_rgb(226, 230, 240),
    muted: Color32::from_rgb(160, 168, 188),
};

const LIGHT: Palette = Palette {
    window: Color32::from_rgb(240, 242, 247),
    panel: Color32::from_rgb(248, 249, 252),
    card: Color32::from_rgb(255, 255, 255),
    hover: Color32::from_rgb(228, 232, 242),
    border: Color32::from_rgb(212, 217, 230),
    text: Color32::from_rgb(30, 34, 46),
    muted: Color32::from_rgb(88, 96, 117),
};

const fn palette(dark: bool) -> &'static Palette {
    if dark { &DARK } else { &LIGHT }
}

/// Font for headings.
pub fn heading_family() -> FontFamily {
    FontFamily::Name("heading".into())
}

/// Installs the fonts. Call this once, before the first frame.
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
            Density::Comfortable => (egui::vec2(10.0, 10.0), egui::vec2(12.0, 7.0), 30.0),
            Density::Compact => (egui::vec2(8.0, 5.0), egui::vec2(8.0, 3.0), 22.0),
        };
        let size = appearance.font_size;
        style.text_styles = [
            (TextStyle::Small, size * 0.86, FontFamily::Proportional),
            (TextStyle::Body, size, FontFamily::Proportional),
            (TextStyle::Button, size, FontFamily::Proportional),
            (TextStyle::Heading, size * 1.5, heading_family()),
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

/// Black or white, whichever is easier to read on `background`.
pub fn readable_on(background: Color32) -> Color32 {
    // Relative luminance as defined by WCAG 2.
    let channel = |value: u8| {
        let value = f32::from(value) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let luminance = 0.2126 * channel(background.r())
        + 0.7152 * channel(background.g())
        + 0.0722 * channel(background.b());
    // At this luminance the contrast with black and with white is the same.
    if luminance > 0.179 {
        Color32::BLACK
    } else {
        Color32::WHITE
    }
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
    visuals.hyperlink_color = accent;
    visuals.selection.bg_fill = accent;
    visuals.selection.stroke = Stroke::new(1.0, readable_on(accent));
    visuals.slider_trailing_fill = true;

    let widgets = &mut visuals.widgets;
    for (widget, fill, border) in [
        (&mut widgets.noninteractive, colors.panel, colors.border),
        (&mut widgets.inactive, colors.card, colors.border),
        (&mut widgets.hovered, colors.hover, accent),
        (&mut widgets.active, colors.hover, accent),
        (&mut widgets.open, colors.hover, colors.border),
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

/// Text and background colour of the badge for an algorithm.
pub fn strength_colors(strength: Strength, visuals: &Visuals) -> (Color32, Color32) {
    let (dark, light) = match strength {
        Strength::PostQuantum => ((94, 224, 160), (14, 104, 62)),
        Strength::Hybrid => ((120, 200, 255), (10, 88, 146)),
        Strength::Classical => ((245, 190, 100), (130, 76, 0)),
    };
    let (r, g, b) = if visuals.dark_mode { dark } else { light };
    let text = Color32::from_rgb(r, g, b);
    (text, text.gamma_multiply(0.14))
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
