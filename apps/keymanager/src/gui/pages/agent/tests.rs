use super::*;
use crate::gui::pages::testing::{open, wait};
use crate::gui::pages::{Page, Pages};
use egui::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use km_agent::client::OtherAgent;
use km_agent::policy::{Approval, Policy};

const SOCKET: &str = "/run/other/agent.sock";

/// Shows the page with an agent that said this. No agent is asked.
fn page(state: State, in_use: InUse) -> (tempfile::TempDir, Harness<'static, Pages>) {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = open(Page::Agent, Paths::below(dir.path()));
    let key = AgentKey {
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: "SHA256:theirs".to_owned(),
        comment: "me@laptop".to_owned(),
        public_key: "ssh-ed25519 AAAA".to_owned(),
    };
    harness.state_mut().agent = Agent {
        status: Latest::done(state),
        in_use: Some(in_use),
        list: Some(Task::Done(Ok(vec![key]))),
        ..Agent::default()
    };
    harness.run_steps(3);
    (dir, harness)
}

fn held(name: &str) -> HeldKey {
    HeldKey {
        name: name.to_owned(),
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: format!("SHA256:{name}"),
        openpgp: false,
        certificate: (name == "work").then(|| "alice at work".to_owned()),
        policy: Policy {
            approval: Approval::Always,
            ..Policy::default()
        },
        lifetime: None,
        waiting: false,
        signs_with: None,
        opens: false,
        logs_in_with: Vec::new(),
        device: None,
        sha1: false,
        sha1_openpgp: false,
    }
}

fn shows(harness: &Harness<'_, Pages>, text: &str) -> bool {
    harness.query_all_by_label_contains(text).next().is_some()
}

fn is_enabled(harness: &Harness<'_, Pages>, button: &str) -> bool {
    let button = harness.get_by_role_and_label(Role::Button, button);
    !button.accesskit_node().is_disabled()
}

fn click(harness: &mut Harness<'_, Pages>, button: &str) {
    harness
        .get_by_role_and_label(Role::Button, button)
        .click_accesskit();
    harness.run_steps(3);
}

#[test]
fn agent_that_does_not_run_can_be_started() {
    let (_dir, harness) = page(Ok(None), InUse::Nothing);
    assert!(is_enabled(&harness, "Start the agent"));
    assert!(shows(&harness, "Not running") && shows(&harness, "Not set up"));
    // Without an agent, none of this could do anything.
    for text in ["Keys", "Lock", "Stop the agent", "GnuPG", "Other agents"] {
        assert!(!shows(&harness, text), "{text}");
    }
}

#[test]
fn problem_with_the_agent_is_told() {
    let (_dir, harness) = page(Err("it is too old".to_owned()), InUse::Ours);
    assert!(shows(&harness, "It is too old"));
}

#[test]
fn agent_without_keys_takes_some() {
    let (_dir, mut harness) = page(Ok(Some(Status::default())), InUse::Ours);
    assert!(shows(&harness, "The agent holds no keys."));
    assert!(shows(&harness, "Uses this agent"));
    assert!(!shows(&harness, "SSH agent in use"));
    click(&mut harness, &format!("{}  Add key", icon::PLUS));
    assert!(shows(&harness, "Add a key to the agent"));
    // The list comes from the background and moves the buttons, so a click before
    // that could miss.
    wait(&mut harness, |harness| {
        shows(harness, "You have no key that can sign yet.")
    });
    assert!(!is_enabled(&harness, "Add key"));
    click(&mut harness, "Cancel");
    assert!(!shows(&harness, "Add a key to the agent"));
}

#[test]
fn keys_show_their_limits_and_their_details_on_request() {
    let status = Status {
        keys: vec![held("home"), held("work")],
        ..Status::default()
    };
    let (_dir, mut harness) = page(Ok(Some(status)), InUse::Ours);
    let limits = harness.query_all_by_label("Used without asking");
    assert_eq!(limits.count(), 2);
    let forget = harness.query_all_by_label_contains("Forget");
    assert_eq!(forget.count(), 2);
    assert!(!shows(&harness, "SHA256:"));
    click(&mut harness, "Show details of work");
    assert!(shows(&harness, "SHA256:work") && shows(&harness, "alice at work"));
    assert!(!shows(&harness, "SHA256:home"));
    click(&mut harness, "Hide details of work");
    assert!(!shows(&harness, "SHA256:"));
}

#[test]
fn keys_of_the_same_person_show_what_kind_they_are() {
    let pgp = HeldKey {
        algorithm: "openpgp".to_owned(),
        openpgp: true,
        signs_with: Some("AAAA".to_owned()),
        opens: true,
        ..held("me")
    };
    let status = Status {
        keys: vec![pgp.clone(), held("me")],
        ..Status::default()
    };
    let (_dir, harness) = page(Ok(Some(status)), InUse::Ours);
    assert_eq!(harness.query_all_by_label("OpenPGP key").count(), 1);
    assert_eq!(harness.query_all_by_label("SSH key").count(), 1);
    assert!(shows(&harness, "Signs and decrypts"));
    assert!(shows(&harness, "For SSH logins and signatures"));
    let waiting = HeldKey {
        waiting: true,
        signs_with: None,
        opens: false,
        ..pgp
    };
    assert_eq!(uses(&waiting), "For OpenPGP signatures and messages");
}

#[test]
fn locked_agent_can_only_be_unlocked_or_stopped() {
    let status = Status {
        locked: true,
        ..Status::default()
    };
    let (_dir, mut harness) = page(Ok(Some(status)), InUse::Ours);
    assert!(!is_enabled(&harness, "Unlock"));
    assert!(is_enabled(
        &harness,
        &format!("{}  Stop the agent", icon::STOP)
    ));
    for text in ["Add key", "The agent holds no keys", "GnuPG"] {
        assert!(!shows(&harness, text), "{text}");
    }
    harness
        .get_by_role_and_label(Role::PasswordInput, "Password of the agent")
        .focus();
    harness.run_steps(2);
    harness.event(egui::Event::Text("secret".to_owned()));
    harness.run_steps(2);
    assert!(is_enabled(&harness, "Unlock"));
}

#[test]
fn password_for_the_lock_is_forgotten_with_the_dialog() {
    let (_dir, mut harness) = page(Ok(Some(Status::default())), InUse::Ours);
    click(&mut harness, &format!("{}  Lock", icon::LOCK));
    assert!(!is_enabled(&harness, "Lock"));
    harness
        .get_by_role_and_label(Role::PasswordInput, "New password for the lock")
        .focus();
    harness.run_steps(2);
    harness.event(egui::Event::Text("secret".to_owned()));
    harness.run_steps(2);
    assert!(is_enabled(&harness, "Lock"));
    click(&mut harness, "Cancel");
    assert!(harness.state().agent.password.is_empty());
}

#[test]
fn keys_of_another_agent_in_use_are_shown_also_when_ours_does_not_run() {
    for state in [Ok(None), Ok(Some(Status::default()))] {
        let offers = matches!(state, Ok(Some(_)));
        let (_dir, harness) = page(state, InUse::Other(SOCKET.into()));
        for text in [
            "SSH agent in use",
            "Uses another agent",
            SOCKET,
            "me@laptop",
            "SHA256:theirs",
            "Remove from agent",
        ] {
            assert!(shows(&harness, text), "{text}");
        }
        assert_eq!(shows(&harness, "Add agent in use"), offers);
    }
}

#[test]
fn only_agents_from_the_settings_can_be_left_out() {
    let other = |socket: &str| OtherAgent {
        socket: socket.into(),
        keys: Some(2),
    };
    let status = Status {
        others: vec![other(SOCKET), other("/run/started/with")],
        ..Status::default()
    };
    let (_dir, mut harness) = page(Ok(Some(status)), InUse::Other(SOCKET.into()));
    assert!(shows(&harness, "2 added"));
    // It is one of them already.
    assert!(!shows(&harness, "Add agent in use"));
    assert!(!shows(&harness, "Leave out"));
    let settings = &mut harness.state_mut().shared.settings;
    settings.agent.add(std::path::Path::new(SOCKET));
    harness.run_steps(2);
    assert_eq!(harness.query_all_by_label("Leave out").count(), 1);
}

#[test]
fn warnings_are_shown_only_when_they_apply() {
    let warnings = [MISSES_LOCK, CANNOT_ASK, CAN_BE_SWAPPED];
    let mut key = held("home");
    key.waiting = true;
    let status = Status {
        keys: vec![key],
        misses_lock: true,
        cannot_ask: true,
        can_be_swapped: true,
        ..Status::default()
    };
    let (_dir, harness) = page(Ok(Some(status)), InUse::Ours);
    assert!(warnings.iter().all(|text| shows(&harness, text)));
    let (_dir, harness) = page(Ok(Some(Status::default())), InUse::Ours);
    assert!(!warnings.iter().any(|text| shows(&harness, text)));
}

#[test]
fn command_for_the_shell_is_shown_on_request() {
    let (_dir, mut harness) = page(Ok(None), InUse::Nothing);
    let command = "Use this agent for SSH";
    assert!(!shows(&harness, command));
    click(&mut harness, "Show command");
    assert!(shows(&harness, command));
    click(&mut harness, "Hide command");
    assert!(!shows(&harness, command));
}

#[test]
fn commands_for_gnupg_are_there_until_it_uses_this_agent() {
    let mut status = Status::default();
    let (_dir, mut harness) = page(Ok(Some(status.clone())), InUse::Ours);
    assert!(is_enabled(&harness, "Set up"));
    assert!(!shows(&harness, "Commands for systemd"));
    harness.state_mut().shared.settings.agent.gnupg = true;
    harness.run_steps(2);
    assert!(shows(&harness, "Not ready") && shows(&harness, "Commands for systemd"));
    status.gnupg = Some(km_agent::client::GnupgStatus::default());
    harness.state_mut().agent.status = Latest::done(Ok(Some(status)));
    harness.run_steps(2);
    assert!(!shows(&harness, "Commands for systemd"));
    assert!(shows(&harness, "Copy new keys") && shows(&harness, "Leave GnuPG to its own agent"));
}

#[test]
fn settings_change_only_after_the_agent_has_agreed() {
    let run = |result, change| {
        let mut settings = Settings::default();
        settings.agent.add(std::path::Path::new("/run/known"));
        let mut page = Agent {
            change: Some((Task::Done(result), change)),
            ..Agent::default()
        };
        page.finish_change(&mut settings);
        (settings.agent.gnupg, settings.agent.join)
    };
    let known = || PathBuf::from("/run/known");
    let ok = || Ok("done".to_owned());
    let failed = || Err("no".to_owned());
    assert!(run(ok(), Change::Gnupg).0);
    assert!(!run(failed(), Change::Gnupg).0);
    assert_eq!(run(ok(), Change::Join(SOCKET.into())).1.len(), 2);
    assert_eq!(run(failed(), Change::Join(SOCKET.into())).1, [known()]);
    assert_eq!(run(ok(), Change::Leave(known())).1.len(), 0);
    assert_eq!(run(failed(), Change::Leave(known())).1, [known()]);
}

#[test]
fn agent_that_refuses_an_order_changes_no_settings() {
    // No agent runs with these files, so the order fails.
    let (_dir, mut harness) = page(Ok(Some(Status::default())), InUse::Other(SOCKET.into()));
    click(&mut harness, "Add agent in use");
    wait(&mut harness, |h| h.state().agent.is_idle());
    let settings = &harness.state().shared.settings;
    assert_eq!(settings.agent.join, Vec::<PathBuf>::new());
}

#[test]
fn stopping_the_agent_needs_an_answer() {
    for locked in [false, true] {
        let status = Status {
            locked,
            ..Status::default()
        };
        let (_dir, mut harness) = page(Ok(Some(status)), InUse::Ours);
        click(&mut harness, &format!("{}  Stop the agent", icon::STOP));
        assert!(shows(&harness, "Stop the agent?"), "{locked}");
        assert!(harness.state().agent.is_idle());
        // Enter is no answer.
        harness.key_press(egui::Key::Enter);
        harness.run_steps(3);
        assert!(shows(&harness, "Stop the agent?"));
        click(&mut harness, "Cancel");
        assert!(!shows(&harness, "Stop the agent?"));
        assert!(harness.state().agent.is_idle());
    }
}

#[test]
fn leaving_gnupg_to_its_agent_says_what_is_left_to_do() {
    let (_dir, mut harness) = page(Ok(Some(Status::default())), InUse::Ours);
    harness.state_mut().shared.settings.agent.gnupg = true;
    harness.run_steps(2);
    click(&mut harness, "Leave GnuPG to its own agent");
    assert!(!harness.state().shared.settings.agent.gnupg);
    assert!(shows(&harness, "gpg-agent.socket"));
    // Stopping the agent is one of the steps.
    harness.state_mut().agent.status = Latest::done(Ok(None));
    harness.run_steps(2);
    assert!(shows(&harness, "gpg-agent.socket"));
    click(&mut harness, "Close");
    assert!(!shows(&harness, "gpg-agent.socket"));
}

#[test]
fn state_is_asked_again_when_the_user_comes_back() {
    let (_dir, mut harness) = page(Ok(Some(Status::default())), InUse::Ours);
    assert!(shows(&harness, "Running"));
    harness.event(egui::Event::WindowFocused(true));
    // Nothing runs with these files.
    wait(&mut harness, |harness| shows(harness, "Not running"));
}
