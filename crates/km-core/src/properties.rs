//! What must hold for any file with settings, tried with random contents.

use crate::patch::patch;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;
use toml::{Table, Value};

fn key() -> impl Strategy<Value = String> {
    // Few names, so that two tables often have the same.
    prop_oneof![4 => "[abc]", 1 => "[ab.\"' #]{0,3}"]
}

fn value() -> impl Strategy<Value = Value> {
    let simple = prop_oneof![
        any::<i64>().prop_map(Value::from),
        any::<bool>().prop_map(Value::from),
        "[a-z #\"'\\\\=\\[\\]\t\u{e4}]{0,8}".prop_map(Value::from),
    ];
    simple.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::from),
            btree_map(key(), inner, 0..4)
                .prop_map(|entries| Value::from(entries.into_iter().collect::<Table>())),
        ]
    })
}

fn table() -> impl Strategy<Value = Table> {
    btree_map(key(), value(), 0..5).prop_map(|entries| entries.into_iter().collect())
}

/// Adds comments and blank lines where that does not change the contents.
fn with_comments(table: &Table, places: &[bool]) -> (String, Vec<String>) {
    let mut text = toml::to_string(table).unwrap();
    let mut comments = Vec::new();
    for (number, &is_beside) in places.iter().enumerate() {
        let comment = format!("# comment {number}.");
        let new: String = text
            .lines()
            .enumerate()
            .map(
                |(line, old)| match (line % places.len() == number, is_beside) {
                    (true, true) => format!("{old} {comment}\n"),
                    (true, false) => format!("\n  {comment}\n{old}\n"),
                    _ => format!("{old}\n"),
                },
            )
            .collect();
        if new.contains(&comment) && toml::from_str(&new).is_ok_and(|new: Table| new == *table) {
            text = new;
            comments.push(comment);
        }
    }
    (text, comments)
}

proptest! {
    #[test]
    fn changes_keep_every_comment(
        old in table(),
        new in table(),
        places in vec(any::<bool>(), 1..6),
        windows in any::<bool>(),
    ) {
        let (mut text, comments) = with_comments(&old, &places);
        if windows {
            text = text.replace('\n', "\r\n");
        }
        let count = |text: &str, comment: &str| text.matches(comment).count();
        if let Some(result) = patch(&text, &old, &new) {
            prop_assert_eq!(&toml::from_str::<Table>(&result).unwrap(), &new);
            for comment in &comments {
                let (before, after) = (count(&text, comment), count(&result, comment));
                prop_assert_eq!(before, after, "{} in\n{}\nand in\n{}", comment, text, result);
            }
        }
    }

    #[test]
    fn without_changes_the_text_stays(old in table(), places in vec(any::<bool>(), 1..6)) {
        let (text, _) = with_comments(&old, &places);
        let result = patch(&text, &old, &old);
        prop_assert_eq!(result, Some(text));
    }

    #[test]
    fn one_new_value_changes_one_line(
        old in table(),
        places in vec(any::<bool>(), 1..6),
        number in any::<i64>(),
    ) {
        let mut old = old;
        old.insert("only".to_owned(), 1.into());
        let mut new = old.clone();
        new.insert("only".to_owned(), number.into());
        let (text, _) = with_comments(&old, &places);
        let expected = text.replacen("only = 1", &format!("only = {number}"), 1);
        prop_assert_eq!(patch(&text, &old, &new), Some(expected));
    }
}
