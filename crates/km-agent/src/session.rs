//! Opens session keys that `GnuPG` 2.5 sends for keys on elliptic curves.
//! Earlier versions only ask for the shared secret, and do the rest themselves.

use crate::sexp::Sexp;
use aes_kw::{KeyInit, KwAes128, KwAes192, KwAes256};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

/// A session key as RFC 6637 protects it, without the point of the sender.
pub struct Wrapped {
    /// Numbers of the algorithms in OpenPGP.
    cipher: u8,
    hash: u8,
    /// What else goes into the hash.
    parameters: Vec<u8>,
    key: Vec<u8>,
}

fn hash<D: Digest>(secret: &[u8], parameters: &[u8]) -> Zeroizing<Vec<u8>> {
    let hash = D::new()
        .chain_update([0, 0, 0, 1])
        .chain_update(secret)
        .chain_update(parameters);
    Zeroizing::new(hash.finalize().to_vec())
}

/// The coordinate that counts. Before it is a byte that tells the form of the
/// point, and only a whole point has the other coordinate too.
fn coordinate(shared: &[u8]) -> Option<&[u8]> {
    match shared.split_first()? {
        (0x04, both) => both.get(..both.len() / 2),
        (0x40 | 0x41, one) => Some(one),
        _ => None,
    }
}

impl Wrapped {
    /// Reads the part `ecc` of what the program sends.
    pub fn read(data: &Sexp) -> Option<Self> {
        // The variant for keys of the newer kind, which we do not offer.
        if data.find("t").is_some() {
            return None;
        }
        let number = |name| {
            let text = std::str::from_utf8(data.find(name)?.value()?).ok()?;
            text.parse().ok()
        };
        let (length, key) = data.find("s")?.value()?.split_first()?;
        (usize::from(*length) == key.len()).then_some(())?;
        Some(Self {
            cipher: number("c")?,
            hash: number("h")?,
            parameters: data.find("kdf-params")?.value()?.to_vec(),
            key: key.to_vec(),
        })
    }

    /// Opens it with the shared secret. The result still has its padding.
    pub fn open(&self, shared: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let secret = coordinate(shared)?;
        let hash = match self.hash {
            8 => hash::<Sha256>(secret, &self.parameters),
            9 => hash::<Sha384>(secret, &self.parameters),
            10 => hash::<Sha512>(secret, &self.parameters),
            _ => return None,
        };
        let mut output = Zeroizing::new(vec![0; self.key.len()]);
        let opened = match self.cipher {
            7 => KwAes128::new_from_slice(hash.get(..16)?)
                .ok()?
                .unwrap_key(&self.key, &mut output),
            8 => KwAes192::new_from_slice(hash.get(..24)?)
                .ok()?
                .unwrap_key(&self.key, &mut output),
            9 => KwAes256::new_from_slice(hash.get(..32)?)
                .ok()?
                .unwrap_key(&self.key, &mut output),
            _ => return None,
        };
        let length = opened.ok()?.len();
        output.truncate(length);
        Some(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexp::list;

    const SESSION: [u8; 40] = [5; 40];

    /// What a program sends for this shared secret.
    fn sent(secret: &[u8], cipher: &str) -> Sexp {
        let kek = hash::<Sha256>(secret, b"parameters");
        let mut wrapped = vec![0; 48];
        KwAes256::new_from_slice(&kek)
            .unwrap()
            .wrap_key(&SESSION, &mut wrapped)
            .unwrap();
        let key = [&[48], &wrapped[..]].concat();
        list(
            "ecc",
            [
                list("c", [cipher.into()]),
                list("h", ["8".into()]),
                list("s", [key.into()]),
                list("kdf-params", [b"parameters".to_vec().into()]),
            ],
        )
    }

    #[test]
    fn every_form_of_the_point_opens_the_key() {
        let wrapped = Wrapped::read(&sent(&[7; 32], "9")).unwrap();
        let whole = [&[4][..], &[7; 32], &[8; 32]].concat();
        let short = |mark| [&[mark][..], &[7; 32]].concat();
        for shared in [whole, short(0x40), short(0x41)] {
            assert_eq!(*wrapped.open(&shared).unwrap(), SESSION);
        }
    }

    #[test]
    fn wrong_secret_or_algorithm_opens_nothing() {
        let wrapped = Wrapped::read(&sent(&[7; 32], "9")).unwrap();
        assert!(wrapped.open(&[&[0x40][..], &[6; 32]].concat()).is_none());
        assert!(wrapped.open(&[7; 32]).is_none());
        assert!(wrapped.open(&[]).is_none());
        // AES-128 and 3DES.
        for cipher in ["7", "2"] {
            let wrapped = Wrapped::read(&sent(&[7; 32], cipher)).unwrap();
            assert!(wrapped.open(&[&[0x40][..], &[7; 32]].concat()).is_none());
        }
    }

    #[test]
    fn incomplete_data_is_refused() {
        assert!(Wrapped::read(&list("ecc", [])).is_none());
        assert!(Wrapped::read(&sent(&[7; 32], "x")).is_none());
        let Sexp::List(mut parts) = sent(&[7; 32], "9") else {
            unreachable!()
        };
        // Another length than the one it names.
        parts[3] = list("s", [vec![48, 1, 2].into()]);
        assert!(Wrapped::read(&Sexp::List(parts)).is_none());
    }
}
