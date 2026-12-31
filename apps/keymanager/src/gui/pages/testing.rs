//! What the tests of several pages have in common. Nothing appears on the screen.

use super::{Page, Pages};
use egui_kittest::Harness;
use km_core::settings::Settings;
use km_platform::paths::Paths;

/// Shows one page with these files, and the notices.
pub fn open(page: Page, paths: Paths) -> Harness<'static, Pages> {
    Harness::builder()
        .with_size([1100.0, 2000.0])
        .with_max_steps(200)
        .with_context_setup(crate::gui::theme::install_fonts)
        .build_ui_state(
            move |ui, pages: &mut Pages| {
                pages.collect();
                pages.show(ui, page);
                pages.shared.notices.show(ui);
            },
            Pages::new(paths, Settings::default()),
        )
}

/// Draws the page until something is there, such as the result of work in the
/// background.
pub fn wait(harness: &mut Harness<'_, Pages>, done: impl Fn(&Harness<'_, Pages>) -> bool) {
    // Creating keys without optimisation can take several seconds.
    for _ in 0..3000 {
        harness.run_steps(1);
        if done(harness) {
            harness.run_steps(3);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("this did not happen in time");
}
