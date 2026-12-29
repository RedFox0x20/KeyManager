//! Pages to print: a self-contained HTML document with QR codes and text.

use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use zeroize::Zeroizing;

const STYLE: &str = "\
@page{margin:18mm}\
body{font:11pt/1.45 sans-serif;color:#000;background:#fff;margin:0 auto;max-width:180mm}\
section{break-after:page}section:last-child{break-after:auto}\
h1{font-size:18pt;margin:0 0 4mm}\
svg{display:block;width:100%;height:auto}\
.small{width:70mm}.large{width:120mm}\
pre{font:9pt/1.5 monospace;white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid #000;\
padding:3mm}\
.code{font-size:15pt}\
.warning{border:2px solid #000;padding:3mm;font-weight:bold}";

/// A page cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum PaperError {
    /// QR codes have a limited size.
    #[error(
        "{0} bytes do not fit into a QR code, which post-quantum keys usually exceed; make an \
         encrypted backup and print its passphrase or shares instead"
    )]
    TooLong(usize),
}

/// The typed text differs from the printed one.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ListingError {
    /// These lines contain a mistake.
    #[error("check these lines, something is mistyped: {}", .0.join(", "))]
    Mistyped(Vec<String>),
    /// Lines were left out.
    #[error("line {0} is missing")]
    Missing(usize),
    /// The last line tells that nothing is missing.
    #[error("the last line, with the word END, is missing or mistyped")]
    NoEnd,
}

/// Contents of one page.
#[derive(Default)]
pub struct Page {
    /// Heading.
    pub title: String,
    /// Paragraphs above the code.
    pub text: Vec<String>,
    /// What to be careful about.
    pub warning: Option<String>,
    /// The secret, which goes into the QR code.
    pub secret: Zeroizing<String>,
    /// Whether the secret has several lines, which are then printed with
    /// numbers and checks as [`listing`] makes them.
    pub long: bool,
}

fn escape(text: &str) -> Zeroizing<String> {
    // The longest replacement has 6 characters. A text that grew would leave a
    // copy of the secret in memory.
    let mut safe = Zeroizing::new(String::with_capacity(text.len() * 6));
    for character in text.chars() {
        match character {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            other => safe.push(other),
        }
    }
    safe
}

fn picture(secret: &str) -> Result<Zeroizing<String>, PaperError> {
    let code = QrCode::with_error_correction_level(secret, EcLevel::M)
        .map_err(|_| PaperError::TooLong(secret.len()))?;
    let image = Zeroizing::new(code.render::<svg::Color<'_>>().build());
    // The declaration is valid only at the start of a file.
    let start = image.find("<svg").unwrap_or_default();
    Ok(Zeroizing::new(image[start..].to_owned()))
}

/// Makes a document with these pages. It loads nothing from elsewhere.
///
/// # Errors
/// Fails when a secret is too long for a QR code.
pub fn html(pages: &[Page]) -> Result<Zeroizing<String>, PaperError> {
    let mut parts = vec![Zeroizing::new(format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <title>Key Manager</title>\n\
         <style>{STYLE}</style></head><body>\n"
    ))];
    for page in pages {
        let mut head = format!("<section><h1>{}</h1>\n", escape(&page.title).as_str());
        // Writing to a string cannot fail.
        for text in &page.text {
            let _ = writeln!(head, "<p>{}</p>", escape(text).as_str());
        }
        if let Some(warning) = &page.warning {
            let warning = escape(warning);
            let _ = writeln!(head, "<p class=\"warning\">{}</p>", warning.as_str());
        }
        let size = if page.long { "large" } else { "small" };
        let _ = write!(head, "<div class=\"{size}\">");
        let class = if page.long { "" } else { " class=\"code\"" };
        let text = if page.long {
            escape(&listing(&page.secret))
        } else {
            escape(&page.secret)
        };
        parts.extend([
            Zeroizing::new(head),
            picture(&page.secret)?,
            Zeroizing::new(format!("</div>\n<pre{class}>")),
            text,
            Zeroizing::new("</pre></section>\n".to_owned()),
        ]);
    }
    parts.push(Zeroizing::new("</body></html>\n".to_owned()));
    let parts: Vec<_> = parts.iter().map(|part| part.as_str()).collect();
    Ok(Zeroizing::new(parts.concat()))
}

/// Three characters that change when anything in the line does.
fn check(number: usize, text: &str) -> String {
    let hash = Sha256::new()
        .chain_update(format!("{number} "))
        .chain_update(text)
        .finalize();
    let code = crate::passphrase::encode_groups(&hash[..2]);
    code.chars().take(3).collect()
}

/// Words separated by one space, since spaces are hard to see on paper.
fn squeeze(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text with numbered lines and a check at the end of each one, so that
/// mistakes are found when someone types it.
#[must_use]
pub fn listing(text: &str) -> Zeroizing<String> {
    // Enough for the number, the check and the spaces of each line, so that the
    // text never grows, which would leave a copy in memory.
    let capacity = text.len() + 32 * (text.lines().count() + 1);
    let mut output = Zeroizing::new(String::with_capacity(capacity));
    let mut count = 0;
    for line in text.lines() {
        count += 1;
        let line = Zeroizing::new(squeeze(line));
        let _ = writeln!(
            output,
            "{count:>3}  {}  {}",
            line.as_str(),
            check(count, &line)
        );
    }
    let _ = writeln!(output, "{:>3}  END  {}", count + 1, check(count + 1, "END"));
    output
}

/// Reads such a text after someone typed it.
///
/// # Errors
/// Names the lines with mistakes.
pub fn read_listing(typed: &str) -> Result<Zeroizing<String>, ListingError> {
    let mut output = Zeroizing::new(String::with_capacity(typed.len()));
    let mut wrong = Vec::new();
    let mut expected = 1;
    let mut ended = false;
    for line in typed.lines().map(squeeze).map(Zeroizing::new) {
        if line.is_empty() {
            continue;
        }
        if ended {
            return Err(ListingError::NoEnd);
        }
        let (number, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let Ok(number) = number.parse::<usize>() else {
            wrong.push(format!("the one after {}", expected - 1));
            expected += 1;
            continue;
        };
        if number > expected {
            return Err(ListingError::Missing(expected));
        }
        // An empty line has only its number and the check.
        let (text, code) = rest.rsplit_once(' ').unwrap_or(("", rest));
        if number != expected || !check(number, text).eq_ignore_ascii_case(code) {
            wrong.push(number.to_string());
        }
        if number < expected {
            // Someone typed a line twice, so the next one still has its number.
            continue;
        }
        expected += 1;
        if text == "END" {
            ended = true;
        } else {
            output.push_str(text);
            output.push('\n');
        }
    }
    if !wrong.is_empty() {
        return Err(ListingError::Mistyped(wrong));
    }
    if ended {
        Ok(output)
    } else {
        Err(ListingError::NoEnd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "-----BEGIN KEY-----\nComment: a b\n\nabcdefgh\nijkl==\n-----END KEY-----\n";

    #[test]
    fn typed_text_becomes_the_original_again() {
        let typed = listing(TEXT).replace("  ", "    ");
        assert_eq!(*read_listing(&typed).unwrap(), TEXT);
    }

    #[test]
    fn mistakes_are_located() {
        let typed = listing(TEXT);
        let changed = typed.replace("abcdefgh", "abcdefqh");
        let expected = ListingError::Mistyped(vec!["4".to_owned()]);
        assert_eq!(read_listing(&changed).unwrap_err(), expected);
        let without = |number: usize| -> String {
            let lines = typed.lines().enumerate();
            let lines = lines.filter(|(index, _)| index + 1 != number);
            lines.flat_map(|(_, line)| [line, "\n"]).collect()
        };
        assert_eq!(
            read_listing(&without(5)).unwrap_err(),
            ListingError::Missing(5)
        );
        assert_eq!(read_listing(&without(7)).unwrap_err(), ListingError::NoEnd);
        assert_eq!(read_listing("").unwrap_err(), ListingError::NoEnd);
        // A line that was typed twice does not make the others wrong.
        let third = typed.lines().nth(2).unwrap();
        let twice = typed.replace(third, &format!("{third}\n{third}"));
        let expected = ListingError::Mistyped(vec!["3".to_owned()]);
        assert_eq!(read_listing(&twice).unwrap_err(), expected);
    }

    #[test]
    fn page_is_self_contained_and_escapes_names() {
        let page = Page {
            title: "Key of <script>alert(1)</script>".to_owned(),
            secret: Zeroizing::new("KMS-7KQW".to_owned()),
            ..Page::default()
        };
        let html = html(&[page]).unwrap();
        assert!(!html.contains("<script"));
        assert!(html.contains("<svg") && !html.contains("<?xml"));
        assert!(html.contains("KMS-7KQW"));
        let links = html.replace("http://www.w3.org/2000/svg", "");
        assert!(!links.contains("http://") && !links.contains("https://"));
    }

    #[test]
    fn secrets_that_do_not_fit_are_refused() {
        let page = Page {
            secret: Zeroizing::new("x".repeat(4000)),
            ..Page::default()
        };
        assert!(matches!(html(&[page]), Err(PaperError::TooLong(4000))));
    }
}
