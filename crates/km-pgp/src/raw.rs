//! The parts of a key as `GnuPG` sees them: bare numbers, named by a keygrip.
//!
//! `gpg` builds the packets itself, and asks its agent only for the operation
//! with the secret. That works with classical algorithms, since version 2.4
//! knows no others.

use crate::edit::{SecretHalf as _, unlock};
use crate::elgamal::{self, Public};
use crate::message::{MessageError, broken_hash};
use crate::remote::RawSignature;
use crate::{PublicKey, SecretKey};
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize};
use pgp::crypto::Decryptor as _;
use pgp::crypto::ecdh;
use pgp::crypto::hash::HashAlgorithm;
use pgp::ser::Serialize as _;
use pgp::types::{
    KeyDetails, Mpi, Password, PlainSecretParams, PublicParams, SignatureBytes, SigningKey,
};
use secrecy::SecretString;
use sha1::{Digest as _, Sha1};
use zeroize::Zeroizing;

/// A curve, with the numbers that a keygrip covers.
#[derive(Debug, PartialEq, Eq)]
pub struct Curve {
    /// How `GnuPG` calls it.
    pub name: &'static str,
    oid: &'static str,
    p: &'static str,
    a: &'static str,
    b: &'static str,
    g: &'static str,
    n: &'static str,
}

const CURVES: [Curve; 7] = [
    Curve {
        name: "Ed25519",
        oid: "2B06010401DA470F01",
        p: "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
        a: "01",
        b: "2DFC9311D490018C7338BF8688861767FF8FF5B2BEBE27548A14B235ECA6874A",
        g: "04216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A\
            6666666666666666666666666666666666666666666666666666666666666658",
        n: "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
    },
    Curve {
        name: "Curve25519",
        oid: "2B060104019755010501",
        p: "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
        a: "01DB41",
        b: "01",
        g: "040000000000000000000000000000000000000000000000000000000000000009\
            20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9",
        n: "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
    },
    Curve {
        name: "NIST P-256",
        oid: "2A8648CE3D030107",
        p: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        a: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
        b: "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
        g: "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
            4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
        n: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    },
    Curve {
        name: "NIST P-384",
        oid: "2B81040022",
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE\
            FFFFFFFF0000000000000000FFFFFFFF",
        a: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE\
            FFFFFFFF0000000000000000FFFFFFFC",
        b: "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A\
            C656398D8A2ED19D2A85C8EDD3EC2AEF",
        g: "04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38\
            5502F25DBF55296C3A545E3872760AB73617DE4A96262C6F5D9E98BF9292DC29\
            F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
        n: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF\
            581A0DB248B0A77AECEC196ACCC52973",
    },
    Curve {
        name: "NIST P-521",
        oid: "2B81040023",
        p: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FF",
        a: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FC",
        b: "51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109\
            E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F\
            00",
        g: "0400C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D\
            3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5\
            BD66011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17\
            273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE9476\
            9FD16650",
        n: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E913864\
            09",
    },
    Curve {
        name: "brainpoolP256r1",
        oid: "2B2403030208010107",
        p: "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
        a: "7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
        b: "26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
        g: "048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262\
            547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
        n: "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7",
    },
    Curve {
        name: "brainpoolP384r1",
        oid: "2B240303020801010B",
        p: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123\
            ACD3A729901D1A71874700133107EC53",
        a: "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F\
            8AA5814A503AD4EB04A8C7DD22CE2826",
        b: "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D5\
            7CB4390295DBC9943AB78696FA504C11",
        g: "041D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8\
            E826E03436D646AAEF87B2E247D4AF1E8ABE1D7520F9C2A45CB1EB8E95CFD552\
            62B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
        n: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7\
            CF3AB6AF6B7FC3103B883202E9046565",
    },
];

/// The public numbers of a part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Numbers {
    /// Modulus and exponent.
    Rsa {
        /// The modulus.
        n: Vec<u8>,
        /// The exponent.
        e: Vec<u8>,
    },
    /// A point on a curve, in the form that `GnuPG` writes.
    Ecc {
        /// The curve.
        curve: &'static Curve,
        /// The point.
        q: Vec<u8>,
    },
    /// The numbers of DSA.
    Dsa {
        /// The prime.
        p: Vec<u8>,
        /// Size of the group.
        q: Vec<u8>,
        /// The generator.
        g: Vec<u8>,
        /// The key.
        y: Vec<u8>,
    },
    /// The numbers of `ElGamal`.
    Elgamal {
        /// The prime.
        p: Vec<u8>,
        /// The generator.
        g: Vec<u8>,
        /// The key.
        y: Vec<u8>,
    },
}

/// The primary key or a subkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Fingerprint of the part.
    pub fingerprint: String,
    /// The name that `GnuPG` gives it: 40 hexadecimal digits.
    pub keygrip: String,
    /// The public half.
    pub numbers: Numbers,
    /// Whether its algorithm makes signatures.
    pub signs: bool,
    /// Whether its algorithm decrypts.
    pub decrypts: bool,
}

impl Part {
    /// Whether this is a key for which `gpg` chooses SHA-1 by itself.
    #[must_use]
    pub fn prefers_sha1(&self) -> bool {
        prefers_sha1(&self.numbers)
    }
}

/// The size of the group sets the length of the digest in DSA. For the oldest
/// keys that is the one of SHA-1, which `gpg` then takes.
fn prefers_sha1(numbers: &Numbers) -> bool {
    matches!(numbers, Numbers::Dsa { q, .. } if q.len() == 20 && q.first() >= Some(&0x80))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing into a string cannot fail.
        let _ = write!(text, "{byte:02X}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .filter_map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?))
        .collect()
}

/// A number with its length in bits, as packets contain it.
pub(crate) fn read_mpi(data: &mut &[u8]) -> Option<Vec<u8>> {
    let (bits, rest) = data.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*bits)).div_ceil(8);
    let (number, rest) = rest.split_at_checked(length)?;
    *data = rest;
    Some(number.to_vec())
}

pub(crate) fn numbers(params: &PublicParams) -> Option<Numbers> {
    let bytes = params.to_bytes().ok()?;
    let mut data = &bytes[..];
    match params {
        PublicParams::RSA(_) => Some(Numbers::Rsa {
            n: read_mpi(&mut data)?,
            e: read_mpi(&mut data)?,
        }),
        PublicParams::ECDSA(_) | PublicParams::ECDH(_) | PublicParams::EdDSALegacy(_) => {
            let (&length, rest) = data.split_first()?;
            let (oid, mut rest) = rest.split_at_checked(length.into())?;
            let curve = CURVES.iter().find(|curve| curve.oid == hex(oid))?;
            let q = read_mpi(&mut rest)?;
            Some(Numbers::Ecc { curve, q })
        }
        PublicParams::DSA(_) => Some(Numbers::Dsa {
            p: read_mpi(&mut data)?,
            q: read_mpi(&mut data)?,
            g: read_mpi(&mut data)?,
            y: read_mpi(&mut data)?,
        }),
        PublicParams::Elgamal(_) => {
            let Public { p, g, y } = Public::of(params)?;
            Some(Numbers::Elgamal { p, g, y })
        }
        _ => None,
    }
}

/// A number as `GnuPG` writes it where the first bit is the sign.
#[must_use]
pub fn with_sign(number: &[u8]) -> Vec<u8> {
    let sign: &[u8] = match number.first() {
        Some(byte) if byte & 0x80 != 0 => &[0],
        _ => &[],
    };
    [sign, number].concat()
}

/// SHA-1 is only a name here, and protects nothing.
fn keygrip(numbers: &Numbers) -> String {
    let mut hash = Sha1::new();
    let mut add = |name: char, number: &[u8]| {
        hash.update(format!("(1:{name}{}:", number.len()));
        hash.update(number);
        hash.update(")");
    };
    match numbers {
        Numbers::Rsa { n, .. } => hash.update(with_sign(n)),
        Numbers::Ecc { curve, q } => {
            let q = q.strip_prefix(&[0x40]).unwrap_or(q);
            let known = [
                ('p', curve.p),
                ('a', curve.a),
                ('b', curve.b),
                ('g', curve.g),
                ('n', curve.n),
            ];
            let known = known.map(|(name, number)| (name, unhex(number)));
            for (name, number) in known.iter().map(|(n, v)| (*n, &v[..])).chain([('q', q)]) {
                add(name, number);
            }
        }
        Numbers::Dsa { p, q, g, y } => {
            for (name, number) in [('p', p), ('q', q), ('g', g), ('y', y)] {
                add(name, &with_sign(number));
            }
        }
        Numbers::Elgamal { p, g, y } => {
            for (name, number) in [('p', p), ('g', g), ('y', y)] {
                add(name, &with_sign(number));
            }
        }
    }
    hex(&hash.finalize())
}

fn describe(part: &impl KeyDetails) -> Option<Part> {
    let params = part.public_params();
    let numbers = numbers(params)?;
    Some(Part {
        fingerprint: format!("{:X}", part.fingerprint()),
        keygrip: keygrip(&numbers),
        numbers,
        signs: !matches!(params, PublicParams::ECDH(_) | PublicParams::Elgamal(_)),
        decrypts: matches!(
            params,
            PublicParams::ECDH(_) | PublicParams::RSA(_) | PublicParams::Elgamal(_)
        ),
    })
}

/// The parts of a key that `GnuPG` can use.
pub fn parts(key: &PublicKey) -> Vec<Part> {
    let subkeys = key.public_subkeys.iter();
    describe(&key.primary_key)
        .into_iter()
        .chain(subkeys.filter_map(|subkey| describe(&subkey.key)))
        .collect()
}

/// A secret key whose parts are used one by one.
pub struct RawKey {
    pub(crate) key: Box<SecretKey>,
    pub(crate) password: Password,
}

/// What a part should decrypt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encrypted {
    /// A number for RSA.
    Rsa(Vec<u8>),
    /// The point of the sender, for a curve.
    Ecdh(Vec<u8>),
    /// The two numbers of `ElGamal`.
    Elgamal {
        /// The key of the sender for this message.
        a: Vec<u8>,
        /// The hidden contents.
        b: Vec<u8>,
    },
}

fn shared_point<C>(secret: &elliptic_curve::SecretKey<C>, point: &[u8]) -> Option<Vec<u8>>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
{
    // Refuses points that are not on the curve, which would reveal the secret.
    let point = elliptic_curve::PublicKey::<C>::from_sec1_bytes(point).ok()?;
    let shared = point.to_projective() * *secret.to_nonzero_scalar();
    let shared = elliptic_curve::PublicKey::<C>::from_affine(shared.into()).ok()?;
    Some(shared.as_affine().to_sec1_point(false).to_bytes().into())
}

fn shared_secret(secret: &ecdh::SecretKey, point: &[u8]) -> Option<Vec<u8>> {
    match secret {
        ecdh::SecretKey::Curve25519Legacy(secret) => {
            let point: [u8; 32] = point.strip_prefix(&[0x40])?.try_into().ok()?;
            let secret = x25519_dalek::StaticSecret::from(*secret.as_bytes());
            let shared = secret.diffie_hellman(&point.into());
            // Otherwise, the sender chose a point that gives the same for all.
            shared.was_contributory().then_some(())?;
            Some([&[0x40], &shared.as_bytes()[..]].concat())
        }
        ecdh::SecretKey::P256 { secret } => shared_point(secret, point),
        ecdh::SecretKey::P384 { secret } => shared_point(secret, point),
        ecdh::SecretKey::P521 { secret } => shared_point(secret, point),
        ecdh::SecretKey::BrainpoolP256 { secret } => shared_point(secret, point),
        ecdh::SecretKey::BrainpoolP384 { secret } => shared_point(secret, point),
        ecdh::SecretKey::Unsupported { .. } => None,
    }
}

impl RawKey {
    /// Unlocks a key.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn new(key: SecretKey, passphrase: Option<&SecretString>) -> Result<Self, MessageError> {
        let password = unlock(&key, passphrase)?;
        let key = Box::new(key);
        Ok(Self { key, password })
    }

    /// Signs a digest. `part` is a fingerprint, and `hash` the number of the
    /// algorithm. SHA-1 works only for keys for which `gpg` chooses it, and the
    /// caller has to warn the user of it.
    ///
    /// # Errors
    /// Fails when the part is not here or cannot sign, the algorithm is weak, or
    /// the digest does not have its length.
    pub fn sign(&self, part: &str, hash: u8, digest: &[u8]) -> Result<RawSignature, MessageError> {
        let is_weak = broken_hash(hash).is_some();
        let hash = HashAlgorithm::from(hash);
        if hash.digest_size() != Some(digest.len()) {
            return Err(MessageError::Unrecognized("digest"));
        }
        let sign = |key: &dyn SigningKey| -> Result<SignatureBytes, MessageError> {
            let may_use_sha1 =
                || numbers(key.public_params()).is_some_and(|numbers| prefers_sha1(&numbers));
            if is_weak && !(hash == HashAlgorithm::Sha1 && may_use_sha1()) {
                return Err(MessageError::Unrecognized("digest"));
            }
            Ok(key.sign(&self.password, hash, digest)?)
        };
        let primary = &self.key.primary_key;
        if primary.is_here() && format!("{:X}", primary.fingerprint()) == part {
            return Ok(sign(primary)?.into());
        }
        let mut subkeys = self.key.secret_subkeys.iter().map(|subkey| &subkey.key);
        let subkey = subkeys.find(|k| k.is_here() && format!("{:X}", k.fingerprint()) == part);
        Ok(sign(subkey.ok_or(MessageError::Unrecognized("key"))?)?.into())
    }

    /// Decrypts a number. Returns the contents without padding for RSA, the
    /// shared point for a curve, and the number with its padding for `ElGamal`,
    /// where `gpg` removes it.
    ///
    /// # Errors
    /// Fails when the part is not here, or the number is not for it.
    pub fn decrypt(
        &self,
        part: &str,
        encrypted: &Encrypted,
    ) -> Result<Zeroizing<Vec<u8>>, MessageError> {
        let work = |public: &PublicParams, secret: &PlainSecretParams| {
            Ok(match (secret, encrypted) {
                (PlainSecretParams::RSA(key), Encrypted::Rsa(number)) => {
                    key.decrypt(&Mpi::from_slice(number)).ok()
                }
                (PlainSecretParams::ECDH(key), Encrypted::Ecdh(point)) => {
                    shared_secret(key, point).map(Zeroizing::new)
                }
                (PlainSecretParams::Elgamal(key), Encrypted::Elgamal { a, b }) => {
                    let public = Public::of(public);
                    let padded = public.and_then(|p| elgamal::decrypt(&p, key.as_bytes(), a, b));
                    // A number does not begin with zeros.
                    padded.map(|mut padded| {
                        let zeros = padded.iter().take_while(|byte| **byte == 0).count();
                        drop(padded.drain(..zeros));
                        padded
                    })
                }
                _ => None,
            })
        };
        let primary = &self.key.primary_key;
        let opened = if primary.is_here() && format!("{:X}", primary.fingerprint()) == part {
            primary.unlock(&self.password, work)??
        } else {
            let mut subkeys = self.key.secret_subkeys.iter().map(|subkey| &subkey.key);
            let subkey = subkeys.find(|k| k.is_here() && format!("{:X}", k.fingerprint()) == part);
            let subkey = subkey.ok_or(MessageError::Unrecognized("key"))?;
            subkey.unlock(&self.password, work)??
        };
        opened.ok_or(MessageError::CannotOpen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{DsaKeySize, KeyType, SecretKeyParamsBuilder};

    const MD5: (u8, &[u8]) = (1, &[7; 16]);
    const SHA1: (u8, &[u8]) = (2, &[7; 20]);
    const RIPEMD160: (u8, &[u8]) = (3, &[7; 20]);
    const SHA256: (u8, &[u8]) = (8, &[7; 32]);

    /// A key without a passphrase, and its only part.
    fn generate(kind: KeyType) -> (RawKey, Part) {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(kind)
            .can_sign(true)
            .primary_user_id("Me".into());
        let key = params.build().unwrap().generate(&mut rand::rng()).unwrap();
        let part = parts(&key.to_public_key()).remove(0);
        (RawKey::new(key, None).unwrap(), part)
    }

    fn signs(key: &(RawKey, Part), (hash, digest): (u8, &[u8])) -> bool {
        key.0.sign(&key.1.fingerprint, hash, digest).is_ok()
    }

    #[test]
    fn oldest_dsa_key_signs_with_sha1_but_nothing_weaker() {
        let key = generate(KeyType::Dsa(DsaKeySize::B1024));
        assert!(key.1.prefers_sha1());
        assert!(signs(&key, SHA1) && signs(&key, SHA256));
        assert!(!signs(&key, MD5) && !signs(&key, RIPEMD160));
        assert!(!signs(&key, (2, &[7; 32])));
    }

    #[test]
    fn other_keys_never_sign_with_weak_algorithms() {
        for kind in [
            KeyType::Dsa(DsaKeySize::B2048),
            KeyType::Rsa(2048),
            KeyType::Ed25519Legacy,
        ] {
            let key = generate(kind.clone());
            assert!(!key.1.prefers_sha1(), "{kind:?}");
            assert!(signs(&key, SHA256), "{kind:?}");
            for digest in [MD5, SHA1, RIPEMD160] {
                assert!(!signs(&key, digest), "{kind:?} {digest:?}");
            }
        }
    }
}
