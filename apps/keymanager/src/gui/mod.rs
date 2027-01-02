//! The graphical interface.

mod about;
mod accessible;
mod advisory;
mod app;
mod browser;
mod card_pin;
mod clipboard;
mod commands;
mod detect;
mod dialogs;
mod dropped;
mod facts;
mod file_field;
#[cfg(unix)]
mod handoff;
mod logo;
mod notice;
#[cfg(feature = "offscreen")]
pub mod offscreen;
mod pages;
mod palette;
pub mod prompt;
mod questions;
mod theme;
mod widgets;
mod worker;

use anyhow::{Result, anyhow, bail};
use clipboard::Clipboard;
use km_core::settings::Settings;
use km_platform::paths::Paths;

/// Opens the main window and returns when it closes.
pub fn run(paths: Paths) -> Result<()> {
    if !can_open_window() {
        bail!("no graphical display is available; see `keymanager --help` for commands");
    }
    km_platform::fs::create_private_dir(paths.data())?;
    crate::new_keys::refresh(false, || ());

    // A broken settings file must not lock the user out of the application, but
    // they need to know why their settings are missing.
    let (settings, problem) = match Settings::load(&paths) {
        Ok(settings) => (settings, None),
        Err(error) => (Settings::default(), Some(error.to_string())),
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(logo::window_icon(settings.appearance.icon))
            .with_app_id("keymanager")
            .with_title("Key Manager")
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([640.0, 420.0]),
        persistence_path: Some(paths.data().join("window.ron")),
        ..Default::default()
    };
    eframe::run_native(
        "keymanager",
        options,
        Box::new(move |cc| {
            let page = cc.storage.and_then(app::restore_page);
            theme::install_fonts(&cc.egui_ctx);
            let mut app = app::App::new(paths, settings, problem, page);
            // Only here, so that tests and pictures never reach what the user copied.
            app.use_clipboard(Clipboard::of_desktop(&cc.egui_ctx));
            app.include_hosts();
            Ok(Box::new(app))
        }),
    )
    // The error is not `Send`, which `anyhow` needs.
    .map_err(|error| anyhow!("cannot open the window: {error}"))
}

/// Whether a window can appear. Systems other than Linux always have a desktop, so
/// `KEYMANAGER_NO_WINDOW=1` is the only way to keep windows away there.
pub fn can_open_window() -> bool {
    let unwanted = std::env::var_os("KEYMANAGER_NO_WINDOW").is_some_and(|v| !v.is_empty());
    // Tests must not disturb whoever works at this computer.
    !cfg!(test) && !unwanted && (!cfg!(target_os = "linux") || has_display())
}

fn has_display() -> bool {
    is_any_set(&["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY"])
}

/// Whether files can be dropped on the window. The library for windows has no support
/// for that on Wayland, which it prefers to X11.
pub fn takes_dropped_files() -> bool {
    !cfg!(target_os = "linux") || !is_any_set(&["WAYLAND_DISPLAY", "WAYLAND_SOCKET"])
}

/// What an empty field for a file says.
pub fn file_hint() -> &'static str {
    if takes_dropped_files() {
        "Type a path, or drop a file here"
    } else {
        "Type a path, or choose a file"
    }
}

fn is_any_set(names: &[&str]) -> bool {
    let mut values = names.iter().filter_map(std::env::var_os);
    values.any(|value| !value.is_empty())
}
