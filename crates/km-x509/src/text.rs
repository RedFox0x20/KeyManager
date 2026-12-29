//! Text from others in our own messages.

/// Keeps text from others on one line, so that it cannot pass for a message of
/// our own. Every error that contains such text has to use this.
pub(crate) fn one_line(text: &str) -> String {
    let is_kept = |c: char| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}');
    text.chars()
        .map(|c| if is_kept(c) { c } else { '\u{fffd}' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_harmful_is_replaced() {
        assert_eq!(one_line("Zoë, \u{5317}\u{4eac}"), "Zoë, \u{5317}\u{4eac}");
        assert_eq!(
            one_line("no\u{1b}[2J\r\nerror\u{2028}x"),
            "no\u{fffd}[2J\u{fffd}\u{fffd}error\u{fffd}x"
        );
    }
}
