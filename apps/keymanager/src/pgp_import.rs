//! What the command line and the window have in common after they imported
//! OpenPGP keys.

use crate::activity::record;
use crate::messages::printable;
use crate::own::PGP_HINT;
use anyhow::Result;
use km_pgp::store::{Import, Imported, KeyStore};
use km_platform::paths::Paths;

/// Records the imported keys. A new secret key counts as the user's own only if
/// `is_mine` says so, which gets the name on the key.
pub fn settle(
    paths: &Paths,
    store: &KeyStore,
    import: &mut Import,
    mut is_mine: impl FnMut(&str) -> Result<bool>,
) -> Result<()> {
    for imported in &import.keys {
        let name = imported.key.info.name();
        record(paths, "Imported an OpenPGP key", name);
    }
    for imported in import.keys.iter_mut().filter(|i| is_unclaimed(i)) {
        if is_mine(&printable(imported.key.info.name()))? {
            imported.key = store.claim(&imported.key.info.fingerprint)?;
        }
    }
    Ok(())
}

fn is_unclaimed(imported: &Imported) -> bool {
    imported.key.has_secret() && !imported.key.own
}

/// Tells that the secret key is another one now, and where the previous one is.
pub fn replaced_note(imported: &Imported) -> Option<String> {
    let copy = imported.replaced.as_ref()?;
    Some(format!(
        "The key of {} now has the passphrase of the imported file. The previous secret key is \
         kept unchanged in {}. Delete that file only after you tried the new passphrase.",
        printable(imported.key.info.name()),
        copy.display()
    ))
}

/// Tells that nobody confirmed whose secret key this is.
pub fn unclaimed_note(imported: &Imported) -> Option<String> {
    let name = printable(imported.key.info.name());
    is_unclaimed(imported).then(|| format!("The key of {name} is not verified. {PGP_HINT}"))
}

/// Tells after a key went to a card that earlier copies of its secret are still
/// on this computer.
pub fn leftover_note(store: &KeyStore, fingerprint: &str) -> Option<String> {
    let copies = leftovers(store, fingerprint)?;
    Some(format!(
        "{copies} Delete those files if the secret should be only on the card."
    ))
}

/// Tells after the passphrase of a key changed that earlier copies of its
/// secret still have an old one.
pub fn old_passphrase_note(store: &KeyStore, fingerprint: &str) -> Option<String> {
    let copies = leftovers(store, fingerprint)?;
    Some(format!(
        "{copies} Those files still open with the passphrase that they had, if any. Delete them if \
         you do not need them any more."
    ))
}

fn leftovers(store: &KeyStore, fingerprint: &str) -> Option<String> {
    let copies = store.replaced_copies(fingerprint).ok()?;
    let folder = copies.first()?.parent()?;
    Some(format!(
        "This computer still has secret keys that an import replaced ({}), in {}.",
        copies.len(),
        folder.display()
    ))
}

/// What a question about deleting a key has to add, if earlier copies of its
/// secret are here.
pub fn copies_note(store: &KeyStore, fingerprint: &str) -> Option<String> {
    let copies = store.replaced_copies(fingerprint).ok()?;
    (!copies.is_empty()).then(|| {
        format!(
            "This also deletes the secret keys that an import replaced ({}).",
            copies.len()
        )
    })
}
