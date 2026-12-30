//! What the command line and the graphical interface have in common for SSH keys.

use crate::messages::shell_quote;

/// A name or path as one word of a command that the user copies into a shell.
pub fn word(text: &str) -> String {
    // Elsewhere, a shell would drop the backslash.
    let is_plain =
        |c: char| c.is_alphanumeric() || "/._-@+:".contains(c) || (cfg!(windows) && c == '\\');
    if !text.is_empty() && text.chars().all(is_plain) {
        text.to_owned()
    } else {
        shell_quote(text)
    }
}
