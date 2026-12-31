//! Changes of the configuration of OpenSSH, tried with random files.

use km_ssh::config::{Document, Section};
use proptest::collection::vec;
use proptest::prelude::*;

/// Lines of all kinds, among them some that OpenSSH would refuse. Only a comment right
/// behind the equals sign is missing, because `set` joins it with the new value.
fn text() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        3 => "Host( web| \"web\"| db| web db| \\*|)( # x)?",
        1 => "Match (all|user me)",
        4 => "[ \t]{0,3}(User|user|Port|IdentityFile|ProxyCommand)([ \t]([!-<>-~][ -~]{0,11})?|=([!-\"$-~][ -~]{0,11})?| = [ -~]{0,12})",
        1 => " *#[ -~]{0,8}",
        1 => "[ -~\t\u{e4}]{0,12}",
        1 => "",
    ];
    (vec(line, 0..10), "\n|\r\n", any::<bool>()).prop_map(|(lines, end, is_whole)| {
        let text = lines.join(&end);
        if is_whole { text + &end } else { text }
    })
}

fn option() -> impl Strategy<Value = String> {
    "User|PORT|IdentityFile|ProxyCommand|HostName"
}

/// Leaves out what `set` does not keep as it is: quotes around the whole value, which
/// mean the same as none, a single quote, and an equals sign at the start.
fn value() -> impl Strategy<Value = String> {
    let is_usable = |value: &str| {
        let is_quoted = value.starts_with('\'') && value.ends_with('\'');
        !is_quoted && value.matches('\'').count().is_multiple_of(2) && !value.starts_with('=')
    };
    "[ -~\u{e4}]{1,12}".prop_filter("not usable", move |value| is_usable(value.trim()))
}

/// What a file says apart from one option of one host.
fn others(document: &Document, option: &str) -> Vec<Section> {
    let mut sections = document.sections();
    if let Some(own) = document.host("web")
        && let Some(section) = sections.iter_mut().find(|section| **section == own)
    {
        section
            .settings
            .retain(|setting| !setting.option.eq_ignore_ascii_case(option));
    }
    sections
}

/// The scope and the options, without the places of the lines.
fn meaning(sections: &[Section]) -> Vec<String> {
    let describe = |section: &Section| format!("{:?} {:?}", section.scope, section.settings);
    sections.iter().map(describe).collect()
}

proptest! {
    #[test]
    fn any_text_stays_as_it_is(text in text()) {
        let document = Document::parse(&text);
        prop_assert_eq!(document.to_string(), text);
    }

    #[test]
    fn only_the_wanted_option_changes(text in text(), option in option(), value in value()) {
        let mut document = Document::parse(&text);
        if document.host("web").is_none() {
            document.add_host("web").unwrap();
        }
        let before = document.clone();
        if document.set("web", &option, &value).is_ok() {
            // What counts is the text, since that is what gets written.
            let read = Document::parse(&document.to_string());
            let section = read.host("web").unwrap();
            prop_assert_eq!(section.get(&option), Some(value.trim()), "{}", document);
            prop_assert_eq!(
                meaning(&others(&read, &option)),
                meaning(&others(&before, &option)),
                "{}", document
            );
        } else {
            prop_assert_eq!(document, before);
        }
    }
}
