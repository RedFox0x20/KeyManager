//! Turns the looser encoding that some programs write into DER.

/// Deeper nesting is refused, since it can only be an attack.
const MAX_DEPTH: usize = 48;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const CONSTRUCTED: u8 = 0x20;
/// `[0]`, containing something.
const TAGGED: u8 = 0xa0;
const INDEFINITE: u8 = 0x80;

struct Node<'a> {
    /// Class and number as they are in the input.
    tag: &'a [u8],
    body: Body<'a>,
}

enum Body<'a> {
    Value(&'a [u8]),
    /// A string that came in several pieces.
    Pieces(Vec<&'a [u8]>),
    Nodes(Vec<Node<'a>>),
}

impl<'a> Node<'a> {
    fn is(&self, tag: u8) -> bool {
        self.tag == [tag]
    }

    /// The pieces of a string.
    fn pieces(&self) -> Option<Vec<&'a [u8]>> {
        match &self.body {
            Body::Value(value) => Some(vec![value]),
            Body::Pieces(pieces) => Some(pieces.clone()),
            Body::Nodes(_) => None,
        }
    }
}

enum Length {
    Known(usize),
    /// The contents go on until a mark.
    Marked,
}

struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.input.split_at_checked(count)?;
        self.input = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn tag(&mut self) -> Option<&'a [u8]> {
        let input = self.input;
        let mut length = 1;
        if input.first()? & 0x1f == 0x1f {
            while input.get(length)? & 0x80 != 0 {
                length += 1;
            }
            length += 1;
        }
        self.take(length)
    }

    fn length(&mut self) -> Option<Length> {
        let first = self.byte()?;
        if first < INDEFINITE {
            return Some(Length::Known(first.into()));
        }
        if first == INDEFINITE {
            return Some(Length::Marked);
        }
        let bytes = self.take((first & 0x7f).into())?;
        let length = bytes.iter().try_fold(0_usize, |length, &byte| {
            length.checked_mul(256)?.checked_add(byte.into())
        })?;
        Some(Length::Known(length))
    }

    fn node(&mut self, depth: usize) -> Option<Node<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let tag = self.tag()?;
        let is_constructed = tag.first()? & CONSTRUCTED != 0;
        let nodes = match self.length()? {
            Length::Known(length) => {
                let value = self.take(length)?;
                if !is_constructed {
                    let body = Body::Value(value);
                    return Some(Node { tag, body });
                }
                let mut inner = Reader { input: value };
                let mut nodes = Vec::new();
                while !inner.input.is_empty() {
                    nodes.push(inner.node(depth + 1)?);
                }
                nodes
            }
            Length::Marked if is_constructed => {
                let mut nodes = Vec::new();
                while self.input.get(..2)? != [0, 0] {
                    nodes.push(self.node(depth + 1)?);
                }
                self.take(2)?;
                nodes
            }
            Length::Marked => return None,
        };
        Some(join_strings(tag, nodes))
    }
}

fn collect<'a>(nodes: &[Node<'a>]) -> Option<Vec<&'a [u8]>> {
    let pieces: Option<Vec<_>> = nodes
        .iter()
        .map(|node| node.is(OCTET_STRING).then(|| node.pieces()).flatten())
        .collect();
    Some(pieces?.concat())
}

/// Finds strings that are split into pieces.
fn join_strings<'a>(tag: &'a [u8], mut nodes: Vec<Node<'a>>) -> Node<'a> {
    if tag == [OCTET_STRING | CONSTRUCTED]
        && let Some(pieces) = collect(&nodes)
    {
        return Node {
            tag: &[OCTET_STRING],
            body: Body::Pieces(pieces),
        };
    }
    // The encrypted contents of a message are a string whose tag does not say
    // so: `SEQUENCE { type, algorithm, [0] contents }`.
    if tag == [SEQUENCE]
        && let [kind, algorithm, contents] = &mut nodes[..]
        && kind.is(OBJECT_IDENTIFIER)
        && algorithm.is(SEQUENCE)
        && contents.is(TAGGED)
        && let Body::Nodes(inner) = &contents.body
        && let Some(pieces) = collect(inner)
    {
        *contents = Node {
            tag: &[TAGGED & !CONSTRUCTED],
            body: Body::Pieces(pieces),
        };
    }
    Node {
        tag,
        body: Body::Nodes(nodes),
    }
}

fn write_length(length: usize, output: &mut Vec<u8>) {
    match u8::try_from(length) {
        Ok(short) if short < INDEFINITE => output.push(short),
        _ => {
            let bytes = length.to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(0);
            let bytes = &bytes[start..];
            // The first byte counts the others. A `usize` has 8 at most, so the
            // count never reaches the highest bit.
            output.push(bytes.iter().fold(INDEFINITE, |first, _| first + 1));
            output.extend_from_slice(bytes);
        }
    }
}

fn write(node: &Node<'_>, output: &mut Vec<u8>) {
    output.extend_from_slice(node.tag);
    match &node.body {
        Body::Value(value) => {
            write_length(value.len(), output);
            output.extend_from_slice(value);
        }
        Body::Pieces(pieces) => {
            write_length(pieces.iter().map(|piece| piece.len()).sum(), output);
            for piece in pieces {
                output.extend_from_slice(piece);
            }
        }
        Body::Nodes(nodes) => {
            let mut inner = Vec::new();
            for node in nodes {
                write(node, &mut inner);
            }
            write_length(inner.len(), output);
            output.extend_from_slice(&inner);
        }
    }
}

/// Rewrites a value with known lengths and strings in one piece. What was in
/// DER format already stays the same.
pub fn to_der(input: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader { input };
    let node = reader.node(0)?;
    if !reader.input.trim_ascii().is_empty() {
        return None;
    }
    let mut output = Vec::with_capacity(input.len());
    write(&node, &mut output);
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::to_der;

    #[test]
    fn marked_ends_and_pieces_become_lengths() {
        let input = [
            0x30, 0x80, 0x06, 1, 42, 0x30, 0x80, 0, 0, 0xa0, 0x80, 0x04, 1, 7, 0x04, 1, 8, 0, 0, 0,
            0,
        ];
        let expected = [0x30, 9, 0x06, 1, 42, 0x30, 0, 0x80, 2, 7, 8];
        assert_eq!(to_der(&input).unwrap(), expected);
        assert_eq!(to_der(&expected).unwrap(), expected);
        let nested = [
            0x24, 0x80, 0x24, 0x80, 0x04, 1, 1, 0, 0, 0x04, 1, 2, 0, 0, b'\n',
        ];
        assert_eq!(to_der(&nested).unwrap(), [4, 2, 1, 2]);
    }

    #[test]
    fn long_values_count_the_bytes_of_their_length() {
        for (size, head) in [
            (127, &[4, 127][..]),
            (128, &[4, 0x81, 128]),
            (256, &[4, 0x82, 1, 0]),
            (65_536, &[4, 0x83, 1, 0, 0]),
        ] {
            let expected = [head, &vec![7; size]].concat();
            assert_eq!(to_der(&expected).unwrap(), expected);
        }
    }

    #[test]
    fn damaged_input_is_refused() {
        for input in [
            &[0x30, 0x80, 0, 0, 1][..],
            &[0x30, 0x80, 4],
            &[0x04, 0x80, 0, 0],
            &[0x30, 5, 1],
            &[0x1f, 0xff],
            &[0x04, 0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            &[],
        ] {
            assert!(to_der(input).is_none(), "{input:?}");
        }
        assert!(to_der(&[0x30, 0x80].repeat(100_000)).is_none());
    }
}
