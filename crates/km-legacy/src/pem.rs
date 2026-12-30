//! Finds keys in PEM text, with the headers that the `pem` crates refuse.

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

/// The headers of an encrypted key in the traditional format.
pub struct Encryption<'a> {
    /// Name of the cipher as OpenSSL writes it.
    pub cipher: &'a str,
    /// Start value in hexadecimal digits. The first bytes are also the salt.
    pub iv: &'a str,
}

pub struct Block<'a> {
    pub label: &'a str,
    pub encryption: Option<Encryption<'a>>,
    body: Vec<&'a str>,
}

impl Block<'_> {
    pub fn contents(&self) -> Option<Zeroizing<Vec<u8>>> {
        let text = Zeroizing::new(self.body.concat());
        Base64::decode_vec(&text).ok().map(Zeroizing::new)
    }
}

/// The first private key that is not in the format of OpenSSH. Other blocks, such
/// as parameters and certificates, may come before it.
pub fn find_key(text: &str) -> Option<Block<'_>> {
    let mut lines = text.lines().map(str::trim);
    loop {
        let label = lines.by_ref().find_map(|line| {
            let label = line.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
            matches!(
                label,
                "RSA PRIVATE KEY"
                    | "EC PRIVATE KEY"
                    | "DSA PRIVATE KEY"
                    | "PRIVATE KEY"
                    | "ENCRYPTED PRIVATE KEY"
            )
            .then_some(label)
        })?;
        let mut block = Block {
            label,
            encryption: None,
            body: Vec::new(),
        };
        for line in lines.by_ref() {
            if line.starts_with("-----END ") {
                return Some(block);
            }
            if let Some((name, value)) = line.split_once(':') {
                if name == "DEK-Info" {
                    let (cipher, iv) = value.trim().split_once(',')?;
                    block.encryption = Some(Encryption { cipher, iv });
                }
            } else {
                block.body.push(line);
            }
        }
    }
}
