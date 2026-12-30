//! Curves that a key file describes by all their numbers instead of a name.
//!
//! The `ssh-keygen` of macOS writes such files, and so does OpenSSL on request.

use der::asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, UintRef};
use der::{Sequence, Tag, Tagged};
use std::fmt::Write;

/// The numbers in hexadecimal digits, without zeros at the start.
struct Curve {
    name: ObjectIdentifier,
    prime: &'static str,
    a: &'static str,
    b: &'static str,
    x: &'static str,
    y: &'static str,
    order: &'static str,
}

/// The curves that SSH knows, from SEC 2: P-256, P-384 and P-521.
const CURVES: [Curve; 3] = [
    Curve {
        name: ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
        prime: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        a: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
        b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        x: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        y: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    },
    Curve {
        name: ObjectIdentifier::new_unwrap("1.3.132.0.34"),
        prime: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff00000000\
             00000000ffffffff",
        a: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff00000000\
             00000000fffffffc",
        b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d\
             2a85c8edd3ec2aef",
        x: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c\
             3a545e3872760ab7",
        y: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d\
             7a431d7c90ea0e5f",
        order: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77a\
             ecec196accc52973",
    },
    Curve {
        name: ObjectIdentifier::new_unwrap("1.3.132.0.35"),
        prime: "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             fffffffffffffffffffffffffffffffffffffffffffffffffff",
        a: "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             ffffffffffffffffffffffffffffffffffffffffffffffffffc",
        b: "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e93\
             7b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        x: "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe759\
             28fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        y: "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42\
             640c550b9013fad0761353c7086a272c24088be94769fd16650",
        order: "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f9\
             66b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    },
];

#[derive(Sequence)]
struct Description<'a> {
    version: u8,
    field: Field<'a>,
    coefficients: Coefficients<'a>,
    generator: &'a OctetStringRef,
    order: UintRef<'a>,
    #[asn1(optional = "true")]
    cofactor: Option<UintRef<'a>>,
}

#[derive(Sequence)]
struct Field<'a> {
    kind: ObjectIdentifier,
    prime: UintRef<'a>,
}

#[derive(Sequence)]
struct Coefficients<'a> {
    a: &'a OctetStringRef,
    b: &'a OctetStringRef,
    /// Only tells how the numbers were chosen.
    #[asn1(optional = "true")]
    seed: Option<BitStringRef<'a>>,
}

/// Finds the name of a curve. `None` means that it is not one of those known here.
///
/// Every number has to match: with another generator, for example, somebody could
/// know the private key that belongs to a public key of somebody else.
pub fn name(parameters: AnyRef<'_>) -> Option<ObjectIdentifier> {
    if parameters.tag() == Tag::ObjectIdentifier {
        return parameters.decode_as().ok();
    }
    let found: Description<'_> = parameters.decode_as().ok()?;
    if found.cofactor.is_some_and(|value| value.as_bytes() != [1]) {
        return None;
    }
    let prime = digits(found.field.prime.as_bytes());
    let curve = CURVES.iter().find(|curve| curve.prime == prime)?;
    let matches = digits(found.coefficients.a.as_bytes()) == curve.a
        && digits(found.coefficients.b.as_bytes()) == curve.b
        && digits(found.order.as_bytes()) == curve.order
        && is_generator(found.generator.as_bytes(), curve);
    matches.then_some(curve.name)
}

/// A point has both coordinates, or one and whether the other is odd.
fn is_generator(point: &[u8], curve: &Curve) -> bool {
    let Some((form, coordinates)) = point.split_first() else {
        return false;
    };
    let is_odd = curve.y.ends_with(['1', '3', '5', '7', '9', 'b', 'd', 'f']);
    match form {
        2 | 3 => (*form == 3) == is_odd && digits(coordinates) == curve.x,
        4 => {
            let (x, y) = coordinates.split_at(coordinates.len() / 2);
            digits(x) == curve.x && digits(y) == curve.y
        }
        _ => false,
    }
}

/// Files differ in how many zeros they have at the start of a number.
fn digits(number: &[u8]) -> String {
    let mut text = String::with_capacity(number.len() * 2);
    for byte in number {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text.trim_start_matches('0').to_owned()
}
