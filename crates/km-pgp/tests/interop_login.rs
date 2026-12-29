//! Compares subkeys for logging in with what `GnuPG` makes of them.

use km_pgp::login::usable_login_keys;
use km_pgp::raw::RawKey;
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{Deserializable, SignedSecretKey};
use pgp::types::KeyDetails as _;
use signature::{Signer as _, Verifier as _};

fn gpg(sandbox: &Sandbox, arguments: &str) -> Vec<u8> {
    let common = "--batch --quiet --pinentry-mode loopback --passphrase";
    let mut all: Vec<_> = common.split(' ').collect();
    all.push("");
    all.extend(arguments.split(' '));
    sandbox.run_ok("gpg", &all, b"")
}

#[test]
fn ssh_keys_are_those_that_gnupg_exports() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    for algorithm in ["ed25519", "nistp256", "nistp384", "nistp521", "rsa2048"] {
        gpg(
            &sandbox,
            &format!("--quick-gen-key {algorithm} ed25519 cert never"),
        );
        let id = {
            let key = gpg(&sandbox, &format!("--export-secret-keys ={algorithm}"));
            let key = SignedSecretKey::from_bytes(&key[..]).unwrap();
            assert_eq!(usable_login_keys(&key), [] as [km_pgp::login::LoginKey; 0]);
            format!("{:X}", key.fingerprint())
        };
        gpg(
            &sandbox,
            &format!("--quick-add-key {id} {algorithm} auth never"),
        );
        let key = gpg(&sandbox, &format!("--export-secret-keys {id}"));
        let key = SignedSecretKey::from_bytes(&key[..]).unwrap();
        let logins = usable_login_keys(&key);
        assert_eq!(logins.len(), 1, "{algorithm}");
        let theirs = String::from_utf8(gpg(&sandbox, &format!("--export-ssh-key {id}"))).unwrap();
        let theirs = ssh_key::PublicKey::from_openssh(&theirs).unwrap();
        assert_eq!(logins[0].key.key_data(), theirs.key_data(), "{algorithm}");
        let private = RawKey::new(key, None).unwrap().login_key(&logins[0]);
        let private = private.unwrap();
        let signature = private.key_data().try_sign(b"login").unwrap();
        theirs.key_data().verify(b"login", &signature).unwrap();
    }
}
