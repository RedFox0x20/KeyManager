//! S-expressions in the form that libgcrypt calls canonical: every text comes
//! with its length, as in `(5:value3:abc)`.

use zeroize::Zeroizing;

/// Most lists inside each other. `GnuPG` uses four.
const DEEPEST: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sexp {
    /// Can be the key of a message, so it is erased at its end.
    Text(Zeroizing<Vec<u8>>),
    List(Vec<Self>),
}

impl From<&str> for Sexp {
    fn from(text: &str) -> Self {
        Self::Text(text.as_bytes().to_vec().into())
    }
}

impl From<Vec<u8>> for Sexp {
    fn from(text: Vec<u8>) -> Self {
        Self::Text(text.into())
    }
}

/// Builds a list whose first element says what it is.
pub fn list<const N: usize>(name: &str, rest: [Sexp; N]) -> Sexp {
    Sexp::List(std::iter::once(name.into()).chain(rest).collect())
}

fn parse_at(data: &mut &[u8], depth: usize) -> Option<Sexp> {
    if depth > DEEPEST {
        return None;
    }
    if let Some(rest) = data.strip_prefix(b"(") {
        *data = rest;
        let mut elements = Vec::new();
        loop {
            if let Some(rest) = data.strip_prefix(b")") {
                *data = rest;
                return Some(Sexp::List(elements));
            }
            elements.push(parse_at(data, depth + 1)?);
        }
    }
    let colon = data.iter().position(|byte| *byte == b':')?;
    let digits = data.get(..colon)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let length = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let (text, rest) = data.get(colon + 1..)?.split_at_checked(length)?;
    *data = rest;
    Some(Sexp::Text(text.to_vec().into()))
}

impl Sexp {
    /// Reads one expression. A zero byte may follow, but nothing else.
    pub fn parse(mut data: &[u8]) -> Option<Self> {
        let found = parse_at(&mut data, 0)?;
        data.iter().all(|byte| *byte == 0).then_some(found)
    }

    pub fn write(&self) -> Zeroizing<Vec<u8>> {
        // Growing would leave copies behind.
        let mut written = Zeroizing::new(Vec::with_capacity(self.room()));
        self.write_to(&mut written);
        written
    }

    /// At least as many bytes as it takes to write this.
    fn room(&self) -> usize {
        match self {
            // No length has more digits, and there is a colon.
            Self::Text(text) => 21 + text.len(),
            Self::List(elements) => 2 + elements.iter().map(Self::room).sum::<usize>(),
        }
    }

    fn write_to(&self, written: &mut Vec<u8>) {
        match self {
            Self::Text(text) => {
                written.extend_from_slice(text.len().to_string().as_bytes());
                written.push(b':');
                written.extend_from_slice(text);
            }
            Self::List(elements) => {
                written.push(b'(');
                elements
                    .iter()
                    .for_each(|element| element.write_to(written));
                written.push(b')');
            }
        }
    }

    /// Finds the list with this name directly inside of this one.
    pub fn find(&self, name: &str) -> Option<&Self> {
        let Self::List(elements) = self else {
            return None;
        };
        elements.iter().find(|element| element.is_named(name))
    }

    pub fn is_named(&self, name: &str) -> bool {
        let Self::List(elements) = self else {
            return false;
        };
        matches!(elements.first(), Some(Self::Text(text)) if **text == name.as_bytes())
    }

    /// The text behind the name, as in `(1:a3:abc)`.
    pub fn value(&self) -> Option<&[u8]> {
        match self {
            Self::List(elements) => match &elements[..] {
                [Self::Text(_), Self::Text(value)] => Some(value),
                _ => None,
            },
            Self::Text(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expression_is_read_and_written() {
        let text = b"(7:enc-val(4:ecdh(1:s2:ab)(1:e3:c)()))";
        let read = Sexp::parse(text).unwrap();
        assert_eq!(*read.write(), text);
        assert!(read.is_named("enc-val"));
        let point = read.find("ecdh").and_then(|inner| inner.find("e"));
        assert_eq!(point.and_then(Sexp::value), Some(&b"c)("[..]));
        assert_eq!(Sexp::parse(&[&text[..], b"\0"].concat()), Some(read));
    }

    #[test]
    fn damaged_expressions_are_refused() {
        let deep = "(".repeat(100_000);
        for text in [
            "",
            "(",
            ")",
            "(3:ab)",
            "(3:abc",
            "(3:abc)x",
            "(:)",
            "(-1:a)",
            "(+1:a)",
            "(99999999999999999999999:a)",
            "(18446744073709551615:a)",
            "3",
            &deep,
        ] {
            assert_eq!(Sexp::parse(text.as_bytes()), None, "{text:.20}");
        }
    }
}
