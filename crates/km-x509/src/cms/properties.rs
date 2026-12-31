//! What must hold for any message, tried with random data.

use super::ber::to_der;
use super::mail::{contents, part, read, write_signed};
use proptest::collection::vec;
use proptest::prelude::*;

/// A value as other programs write it, and the same in DER format.
#[derive(Debug, Clone)]
struct Encoded {
    loose: Vec<u8>,
    strict: Vec<u8>,
}

/// The shortest form of a length, as DER demands it.
fn length(length: usize) -> Vec<u8> {
    let bytes = length.to_be_bytes();
    let bytes = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => vec![short],
        _ => [&[0x80 + u8::try_from(bytes.len()).unwrap()], bytes].concat(),
    }
}

/// How the length of a value is written.
#[derive(Debug, Clone, Copy)]
enum Style {
    Shortest,
    /// With more bytes than needed.
    Long,
    /// None, but a mark at the end.
    Marked,
}

fn style() -> impl Strategy<Value = Style> {
    prop_oneof![
        Just(Style::Shortest),
        Just(Style::Long),
        Just(Style::Marked)
    ]
}

fn write(tag: u8, body: &[u8], style: Style) -> Vec<u8> {
    match style {
        Style::Shortest => [&[tag], &length(body.len())[..], body].concat(),
        Style::Long => [&[tag, 0x88], &body.len().to_be_bytes()[..], body].concat(),
        Style::Marked => [&[tag, 0x80], body, &[0, 0]].concat(),
    }
}

/// A string in one piece, or in several.
fn string() -> impl Strategy<Value = Encoded> {
    let piece = (vec(any::<u8>(), 0..200), any::<bool>());
    (vec(piece, 0..4), style()).prop_map(|(pieces, style)| {
        let whole: Vec<_> = pieces.iter().flat_map(|(text, _)| text.clone()).collect();
        let pieces = pieces.iter().flat_map(|(text, long)| {
            let style = if *long { Style::Long } else { Style::Shortest };
            write(0x04, text, style)
        });
        Encoded {
            loose: write(0x24, &pieces.collect::<Vec<_>>(), style),
            strict: write(0x04, &whole, Style::Shortest),
        }
    })
}

fn value() -> impl Strategy<Value = Encoded> {
    let number = vec(any::<u8>(), 1..20).prop_map(|body| Encoded {
        loose: write(0x02, &body, Style::Long),
        strict: write(0x02, &body, Style::Shortest),
    });
    prop_oneof![number, string()].prop_recursive(6, 40, 5, |inner| {
        let tag = prop_oneof![Just(0x30), Just(0x31), Just(0xa0), Just(0xa1)];
        (tag, vec(inner, 0..5), style()).prop_map(|(tag, values, style)| {
            let join = |part: fn(&Encoded) -> &Vec<u8>| values.iter().map(part).cloned().collect();
            let (loose, strict): (Vec<_>, Vec<_>) = (join(|v| &v.loose), join(|v| &v.strict));
            Encoded {
                loose: write(tag, &loose.concat(), style),
                strict: write(tag, &strict.concat(), Style::Shortest),
            }
        })
    })
}

/// A file, and in half of all cases one with text that mail treats in its own way.
fn file() -> impl Strategy<Value = Vec<u8>> {
    let line = prop_oneof![
        "[ -~]{0,30}",
        Just("From here".to_owned()),
        Just("--boundary".to_owned()),
        Just(".".to_owned()),
        "[ -~]{990,1010}",
        ".{0,10}",
    ];
    let end = prop_oneof![Just("\n"), Just("\r\n"), Just("\r"), Just("")];
    let text = vec((line, end), 0..8).prop_map(|lines| {
        let lines = lines.into_iter().map(|(line, end)| line + end);
        lines.collect::<String>().into_bytes()
    });
    prop_oneof![text, vec(any::<u8>(), 0..2000)]
}

proptest! {
    #[test]
    fn loose_encoding_becomes_the_strict_one(value in value()) {
        let strict = Some(value.strict);
        prop_assert_eq!(&to_der(&value.loose), &strict);
        prop_assert_eq!(strict.as_deref().and_then(to_der), strict);
    }

    #[test]
    fn damaged_encoding_is_refused_or_becomes_a_strict_one(
        value in value(),
        position in any::<prop::sample::Index>(),
        new in any::<u8>(),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut data = value.loose;
        let position = position.index(data.len());
        data[position] = new;
        for data in [&data[..], &data[..cut.index(data.len())]] {
            if let Some(strict) = to_der(data) {
                prop_assert_eq!(to_der(&strict), Some(strict));
            }
        }
    }

    #[test]
    fn any_file_survives_as_a_part_of_a_mail(file in file(), signature in vec(any::<u8>(), 1..200)) {
        let part = part(&file);
        prop_assert!(part.is_ascii());
        prop_assert!(part.split(|byte| *byte == b'\n').all(|line| line.len() <= 999));
        prop_assert_eq!(contents(&part), Some(file));
        let found = read(&write_signed(&part, &signature, "sha-512")).unwrap();
        prop_assert_eq!(found.message, signature);
        prop_assert_eq!(found.content, Some(part));
    }

    #[test]
    fn any_mail_is_read_or_refused(
        kind in "multipart/signed|application/pkcs7-mime|text/plain",
        encoding in "base64|quoted-printable|7bit|x",
        parameters in "(; ?(boundary|name)=(\"?b\"?|\"|))?",
        body in "((--b|--b--|=|=4|[a-z]{0,5}|Content-Type: application/pkcs7-signature)(\r?\n)){0,12}",
    ) {
        let mail = format!(
            "Content-Type: {kind}{parameters}\nContent-Transfer-Encoding: {encoding}\n\n{body}"
        );
        // Neither may end the program.
        let _ = read(mail.as_bytes());
        let _ = contents(mail.as_bytes());
    }
}
