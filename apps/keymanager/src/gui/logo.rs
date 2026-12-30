//! The icon of the application, in the colours that the user chose.

use egui::{Color32, CornerRadius, Painter, Pos2, Rect, Stroke, Vec2, pos2};
use km_core::settings::IconColors;

/// Side of the square in which `packaging/icons/keymanager.svg` is drawn.
const GRID: f32 = 64.0;
const LINE_WIDTH: f32 = 5.5;
const BOW_RADIUS: f32 = 7.0;

/// The bow and the lines of each key, on the grid.
const FIRST_KEY: (Pos2, [[Pos2; 2]; 3]) = (
    pos2(22.0, 19.0),
    [
        [pos2(22.0, 26.0), pos2(22.0, 51.0)],
        [pos2(22.0, 42.0), pos2(15.0, 42.0)],
        [pos2(22.0, 51.0), pos2(15.0, 51.0)],
    ],
);
const SECOND_KEY: (Pos2, [[Pos2; 2]; 3]) = (
    pos2(42.0, 45.0),
    [
        [pos2(42.0, 38.0), pos2(42.0, 13.0)],
        [pos2(42.0, 22.0), pos2(49.0, 22.0)],
        [pos2(42.0, 13.0), pos2(49.0, 13.0)],
    ],
);

/// Every choice, in the order of the settings.
pub const ALL: [IconColors; 7] = [
    IconColors::Blue,
    IconColors::Pink,
    IconColors::Green,
    IconColors::Amber,
    IconColors::Violet,
    IconColors::Light,
    IconColors::Gray,
];

/// What the user reads.
pub const fn name(colors: IconColors) -> &'static str {
    match colors {
        IconColors::Blue => "Blue",
        IconColors::Pink => "Pink",
        IconColors::Green => "Green",
        IconColors::Amber => "Amber",
        IconColors::Violet => "Violet",
        IconColors::Light => "Light",
        IconColors::Gray => "Gray",
    }
}

/// Background, first key and second key, as in `packaging/icons/render.sh`.
const fn palette(colors: IconColors) -> [Color32; 3] {
    const WHITE: Color32 = Color32::WHITE;
    let rgb = Color32::from_rgb;
    match colors {
        IconColors::Blue => [rgb(0x22, 0x28, 0x3c), WHITE, rgb(0x5e, 0x81, 0xf4)],
        IconColors::Pink => [
            rgb(0x1e, 0x21, 0x2a),
            rgb(0xe6, 0xe8, 0xee),
            rgb(0xff, 0x8c, 0xc6),
        ],
        IconColors::Green => [rgb(0x17, 0x30, 0x2b), WHITE, rgb(0x4f, 0xd1, 0xa5)],
        IconColors::Amber => [rgb(0x32, 0x29, 0x1a), WHITE, rgb(0xf5, 0xb0, 0x41)],
        IconColors::Violet => [rgb(0x2a, 0x21, 0x42), WHITE, rgb(0xa9, 0x8b, 0xf5)],
        IconColors::Light => [
            rgb(0xf0, 0xf2, 0xf7),
            rgb(0x1e, 0x22, 0x2e),
            rgb(0x4a, 0x69, 0xd0),
        ],
        IconColors::Gray => [rgb(0x26, 0x28, 0x2c), WHITE, rgb(0x9a, 0x9e, 0xa6)],
    }
}

/// Draws the icon as a square around the centre of the area.
pub fn paint(painter: &Painter, area: Rect, colors: IconColors) {
    let square = Rect::from_center_size(area.center(), Vec2::splat(area.size().min_elem()));
    let scale = square.width() / GRID;
    let place = |point: Pos2| square.min + point.to_vec2() * scale;
    let [tile, first, second] = palette(colors);

    // The corners are at most a few points round, which whole numbers can show.
    let corner = CornerRadius::from(14.0 * scale);
    painter.rect_filled(square.shrink(2.0 * scale), corner, tile);
    for ((bow, lines), color) in [(FIRST_KEY, first), (SECOND_KEY, second)] {
        let stroke = Stroke::new(LINE_WIDTH * scale, color);
        painter.circle_stroke(place(bow), BOW_RADIUS * scale, stroke);
        for line in lines {
            let ends = line.map(place);
            painter.line_segment(ends, stroke);
            for end in ends {
                painter.circle_filled(end, stroke.width / 2.0, color);
            }
        }
    }
}

/// The icon for desktops that do not take it from the application menu.
pub fn window_icon(colors: IconColors) -> egui::IconData {
    macro_rules! picture {
        ($name:literal) => {
            include_bytes!(concat!("../../assets/icons/", $name, ".png"))
        };
    }
    let picture: &[u8] = match colors {
        IconColors::Blue => picture!("blue"),
        IconColors::Pink => picture!("pink"),
        IconColors::Green => picture!("green"),
        IconColors::Amber => picture!("amber"),
        IconColors::Violet => picture!("violet"),
        IconColors::Light => picture!("light"),
        IconColors::Gray => picture!("gray"),
    };
    eframe::icon_data::from_png_bytes(picture).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_has_an_icon_in_every_color() {
        for colors in ALL {
            assert_eq!(window_icon(colors).width, 128, "{colors:?}");
        }
    }

    #[test]
    fn colors_match_the_icon_files() {
        let folder = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/icons/colours/keymanager-"
        );
        for colors in ALL {
            let file = format!("{folder}{}.svg", name(colors).to_lowercase());
            let drawing = std::fs::read_to_string(&file).unwrap_or_else(|error| {
                panic!(
                    "cannot read {file}: {error}. The drawings of the icon are not part of the \
                     published crate. Run the tests from the repository: {}",
                    env!("CARGO_PKG_REPOSITORY")
                )
            });
            for color in palette(colors) {
                let [r, g, b, _] = color.to_array();
                let hex = format!("\"#{r:02x}{g:02x}{b:02x}\"");
                assert!(drawing.contains(&hex), "{file} lacks {hex}");
            }
        }
    }
}
