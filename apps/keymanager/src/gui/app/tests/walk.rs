//! Walks through all pages and dialogs, and looks for controls that a screen
//! reader could not name.

use super::*;
use egui::Role;
use egui::accesskit::Action;

use km_core::settings::ListView;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// Runs command lines that fill a home with something for every page.
fn fill(dir: &tempfile::TempDir) {
    let paths = Paths::below(dir.path());
    let work = dir.path().join("w");
    std::fs::create_dir_all(work.join("release")).unwrap();
    std::fs::write(work.join("pw"), "pw\n").unwrap();
    std::fs::write(work.join("release/a.txt"), "a").unwrap();
    let file = |name: &str| work.join(name).display().to_string();
    let run = |line: &str| {
        let words: Vec<_> = line
            .split(' ')
            .map(|word| word.strip_prefix('@').map_or_else(|| word.to_owned(), file))
            .collect();
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        crate::cli::run_for_test(&paths, &words)
            .unwrap_or_else(|error| panic!("{line}: {error:#}"));
    };
    for line in [
        "ssh generate id_open --algorithm ed25519 --no-passphrase",
        "ssh generate id_safe --passphrase-file @pw",
        "pgp generate Me --no-passphrase",
        "pgp generate Anna --passphrase-file @pw --algorithm gnupg-compatible",
        "cert authority generate root --no-passphrase",
        "cert issue web --issuer root --for www.example.org --no-passphrase",
        "cert issue me --issuer root --for me@example.org --usage email --no-passphrase",
        "cert request waiting --for b.example.org --no-passphrase",
        "age generate one --no-passphrase",
        "minisign generate two --no-passphrase",
        "ssh-ca generate staff --no-passphrase",
        "ssh-ca user staff --key id_open --principal alice",
        "contacts import Anna @../ssh/id_safe.pub",
        "backup create -o @all.tar.pgp --passphrase-file @pw",
    ] {
        run(line);
    }
    let config = "Host server\n  HostName 127.0.0.1\n";
    std::fs::write(dir.path().join("ssh/config"), config).unwrap();
}

/// Adds a simulated card with a key. All tests share it, so only one can do this.
#[cfg(feature = "offscreen")]
fn fill_card(dir: &tempfile::TempDir) {
    let work = dir.path().join("w");
    std::fs::write(work.join("pin"), "123456\n").unwrap();
    std::fs::write(work.join("admin"), "12345678\n").unwrap();
    crate::cards::simulate_for_tests(work.join("card.json"));
    let [pin, admin] = ["pin", "admin"].map(|name| work.join(name).display().to_string());
    let words = ["hardware", "pgp", "generate", "Carol"];
    let files = ["--pin-file", &pin, "--admin-pin-file", &admin];
    crate::cli::run_for_test(&Paths::below(dir.path()), &[&words[..], &files].concat()).unwrap();
}

/// Draws until nothing changes any more. Some pages are never at rest, so the
/// number of frames without work is limited. Work gets much longer, because other
/// tests may keep the computer busy.
fn settle(harness: &mut Harness<'static, App>) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut frames = 0;
    while frames < 12 && Instant::now() < deadline {
        harness.run_steps(1);
        // In this order, because work asks for a new frame before it ends.
        let is_working = crate::gui::worker::is_working(&harness.ctx);
        if is_working {
            std::thread::sleep(Duration::from_millis(5));
        } else if harness.ctx.has_requested_repaint() {
            frames += 1;
        } else {
            return;
        }
    }
}

/// Things to click that lead further. Left out is what would talk to a device,
/// a server or another program, or write a file.
fn is_safe(label: &str, has_card: bool) -> bool {
    if label.ends_with("Look for cards") {
        return has_card;
    }
    if label.starts_with("Connect to ") {
        return false;
    }
    ![
        "Connect",
        "Test",
        "Manage keys",
        "Start the agent",
        "Stop the agent",
        "Forget",
        "Remove from agent",
        "Create backup",
        "Make page",
        "Save key",
        "Install key",
        "Both ways",
        "Set up both ways",
        "Check again",
    ]
    .iter()
    .any(|word| label.ends_with(word))
}

/// The names of what can be clicked on the page, or in the dialog above it.
fn choices(harness: &Harness<'static, App>, has_card: bool) -> Vec<(Role, String)> {
    harness
        .root()
        .children_recursive()
        .filter_map(|node| {
            let access = node.accesskit_node();
            let role = access.role();
            let kind = matches!(role, Role::Button | Role::RadioButton | Role::CheckBox);
            let active = access.data().supports_action(Action::Click) && !access.is_disabled();
            // The sidebar has its own test.
            (kind && active && node.rect().left() > 200.0)
                .then(|| access.label())
                .flatten()
                .map(|l| (role, l))
        })
        .filter(|(_, label)| is_safe(label, has_card))
        .collect()
}

/// The names that a screen reader cannot say, because they contain an icon.
fn names_with_icons(harness: &Harness<'static, App>) -> Vec<String> {
    let nodes = harness.root().children_recursive();
    let names = nodes.flat_map(|node| {
        let node = node.accesskit_node();
        // The lines of a text are for its cursor. The text itself has the name.
        let is_read = !node.is_hidden() && node.role() != Role::TextRun;
        let names = [node.label(), node.value()].map(|name| name.filter(|_| is_read));
        names.into_iter().flatten()
    });
    names
        .filter(|name| name.contains(|c| ('\u{e000}'..='\u{f8ff}').contains(&c)))
        .collect()
}

fn click(harness: &mut Harness<'static, App>, role: Role, label: &str) {
    if let Some(node) = harness.query_all_by_role_and_label(role, label).next() {
        node.click_accesskit();
    }
    settle(harness);
}

fn has_dialog(harness: &Harness<'static, App>) -> bool {
    let page = egui::LayerId::background();
    !harness.ctx.memory(|memory| memory.allows_interaction(page))
}

/// Clicks everything on a page once, also what appears on the way. Returns the
/// problems, and the names of what was clicked.
fn walk(
    dir: &tempfile::TempDir,
    page: Page,
    view: ListView,
    has_card: bool,
) -> (Vec<String>, BTreeSet<String>) {
    let mut harness = harness(dir);
    harness.state_mut().content.shared.settings.lists.view = view;
    let mut problems = BTreeSet::new();
    let mut seen = BTreeSet::new();
    open(&mut harness, page);
    settle(&mut harness);
    for _ in 0..200 {
        let place = format!("{page:?}");
        let mut check = |harness: &Harness<'static, App>, after: &str| {
            for control in unnamed_controls(harness) {
                problems.insert(format!("{place}, after {after:?}: {control}"));
            }
            for name in names_with_icons(harness) {
                problems.insert(format!("{place}: icon in {name:?}"));
            }
        };
        check(&harness, "opening");
        let next = choices(&harness, has_card)
            .into_iter()
            .find(|(_, label)| !seen.contains(label));
        let Some((role, label)) = next else { break };
        seen.insert(label.clone());
        click(&mut harness, role, &label);
        check(&harness, &label);
        if has_dialog(&harness) {
            // Only what changes the form: its buttons would carry it out.
            let mut tried = BTreeSet::new();
            while let Some((role, option)) =
                choices(&harness, has_card)
                    .into_iter()
                    .find(|(role, option)| {
                        matches!(role, Role::RadioButton | Role::CheckBox)
                            && !tried.contains(option)
                    })
            {
                click(&mut harness, role, &option);
                check(&harness, &format!("{label} > {option}"));
                tried.insert(option);
            }
        }
        for _ in 0..3 {
            if has_dialog(&harness) {
                press_key(&mut harness, egui::Modifiers::NONE, Key::Escape);
            }
        }
        assert!(!has_dialog(&harness), "{label:?} on {page:?} stays open");
        if harness.state().page != page {
            open(&mut harness, page);
            settle(&mut harness);
        }
    }
    (problems.into_iter().collect(), seen)
}

/// Walks through all pages. `has_card` tells that a simulated card is there, so
/// that looking for cards cannot find a real one.
fn walk_all(dir: &tempfile::TempDir, has_card: bool) -> Vec<String> {
    let mut problems = Vec::new();
    let mut clicked = Vec::new();
    for &page in Page::ALL {
        let (found, names) = walk(dir, page, ListView::List, has_card);
        problems.extend(found);
        clicked.extend(names);
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    clicked
}

#[test]
fn every_control_of_an_empty_home_has_a_name() {
    let dir = tempfile::tempdir().unwrap();
    walk_all(&dir, false);
}

#[test]
fn every_control_of_a_filled_home_has_a_name() {
    let dir = tempfile::tempdir().unwrap();
    fill(&dir);
    #[cfg(feature = "offscreen")]
    fill_card(&dir);
    let has_card = cfg!(feature = "offscreen");
    let clicked = walk_all(&dir, has_card);
    let count = clicked.len();
    assert!(count > 150, "only {count} controls were tried");
    // These are only there when a card was found.
    for name in ["New key on the card", "PINs", "Touch", "Factory reset"] {
        let found = clicked.iter().any(|label| label.ends_with(name));
        assert_eq!(found, has_card, "{name}");
    }
}

/// The actions are on the cards there.
#[test]
fn every_control_on_a_card_has_a_name() {
    let dir = tempfile::tempdir().unwrap();
    fill(&dir);
    for (page, names) in [
        (Page::SshKeys, &["Change passphrase", "Delete"][..]),
        (Page::Hosts, &["server"]),
        (Page::OpenPgp, &["Change expiry", "Revoke", "Delete"]),
        (Page::Contacts, &["Remove person"]),
        (Page::Certificates, &["Export", "Delete"]),
        (Page::SshCa, &["Change passphrase"]),
    ] {
        let (problems, clicked) = walk(&dir, page, ListView::Grid, false);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        for &name in names {
            assert!(
                clicked.iter().any(|label| label.ends_with(name)),
                "{name} on {page:?}: {clicked:?}"
            );
        }
    }
}
