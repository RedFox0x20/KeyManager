//! The graphical interface.

mod app;
mod card_pin;
mod commands;
mod detect;
mod dropped;
mod notice;
#[cfg(feature = "offscreen")]
pub mod offscreen;
mod pages;
mod palette;
pub mod prompt;
mod theme;
mod widgets;
mod worker;

use anyhow::{Result, anyhow, bail};
use km_core::settings::Settings;
use km_platform::paths::Paths;

/// Opens the main window and returns when it closes.
pub fn run(paths: Paths) -> Result<()> {
    if !can_open_window() {
        bail!("no graphical display is available; see `keymanager --help` for commands");
    }
    km_platform::fs::create_private_dir(paths.data())?;
    crate::new_keys::prepare();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(window_icon())
            .with_app_id("keymanager")
            .with_title("Key Manager")
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([640.0, 420.0]),
        persistence_path: Some(paths.data().join("window.ron")),
        ..Default::default()
    };
    // A broken settings file must not lock the user out of the application, but
    // they need to know why their settings are missing.
    let (settings, problem) = match Settings::load(&paths) {
        Ok(settings) => (settings, None),
        Err(error) => (Settings::default(), Some(error.to_string())),
    };
    eframe::run_native(
        "keymanager",
        options,
        Box::new(move |cc| {
            let page = cc.storage.and_then(app::restore_page);
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(app::App::new(paths, settings, problem, page)))
        }),
    )
    // The error is not `Send`, which `anyhow` needs.
    .map_err(|error| anyhow!("cannot open the window: {error}"))
}

/// The icon for desktops that do not take it from the application menu.
fn window_icon() -> egui::IconData {
    let picture = include_bytes!("../../../../packaging/icons/128.png");
    eframe::icon_data::from_png_bytes(picture).unwrap_or_default()
}

/// Whether a window can appear. Other systems always have a desktop.
pub fn can_open_window() -> bool {
    // Tests must not disturb whoever works at this computer.
    !cfg!(test) && (!cfg!(target_os = "linux") || has_display())
}

fn has_display() -> bool {
    ["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_has_an_icon() {
        assert_eq!(window_icon().width, 128);
    }
}
