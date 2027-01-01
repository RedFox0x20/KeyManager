# OpenPGP

Key Manager keeps its OpenPGP keys in its own folder, apart from GnuPG.

    keymanager pgp generate "Me <me@example.org>"
    keymanager pgp list
    keymanager pgp export me@example.org --output me.asc    # give this to others
    keymanager pgp import alice.asc

A new key expires after three years; you can extend it at any time. With every new key, the program
also prepares a [revocation](#revoke-a-key), with which you can declare the key invalid later.

A secret key whose parts are only partly protected by a passphrase cannot be imported. Set one
passphrase for the whole key in the program that it comes from, then export it again. If such a
key is already here, the list says `partly-encrypted`, and `keymanager pgp passwd KEY` protects
all of it.

### When an import replaces your secret key

A file can contain more secret parts of a key than you have, for example the primary key that
you keep elsewhere. The key then takes the secret parts and the passphrase of the file. Nobody
can check without that passphrase whether they are genuine, so the program keeps your previous
secret key in the folder `openpgp/replaced` of its data, as it was, and
says so. Try the new passphrase, then delete that file.

If the new passphrase does not work, go back to the previous key:

    mv PREVIOUS-FILE ~/previous.asc            # the path that the import named
    keymanager pgp delete KEY                  # also deletes the files that are still there
    keymanager pgp import ~/previous.asc --mine

Then delete `~/previous.asc`. Moving a key to a card or changing its passphrase does not touch
the files in `openpgp/replaced`. They still open with the passphrase that they had, and the
program reminds you of them.

## Sign and verify

    keymanager sign report.pdf                 # writes report.pdf.asc
    keymanager verify report.pdf.asc

The result says more than right or wrong: a signature can be valid but made with a key
that nobody confirmed. In scripts:

| Exit code | Meaning |
|---|---|
| 0 | the signature is genuine; a warning says if nobody confirmed whose key it is |
| 3 | the signature is wrong, or refused because others can forge it |
| 4 | nothing is certain: the key is not here, or the signature cannot be checked |

"Cannot be checked" means that nothing speaks against the signature, but the program cannot judge
it. In most cases, the key of the signer is missing: get it, and [compare its
fingerprint](contacts.md#find-keys). Or the signer attached a condition that the program does not know.
Then ask the signer. If GnuPG opens an encrypted message with such a signature, because only GnuPG
has your key, it calls the signature wrong.

With `--require-trusted`, it also ends with 4 if nobody confirmed whose key it is. Use that
whenever a script relies on the signer. If you name people with `--allowed-signers`, a
signature by anyone else ends with 4 too.

## Encrypt and decrypt

    keymanager encrypt report.pdf -r Alice --sign Me
    keymanager encrypt report.pdf --password
    keymanager decrypt report.pdf.pgp

You can always choose several recipients. Add yourself if you want to read the file later.
If you combine recipients with a password, either of them opens the file: the recipients need
only their keys. Choose no recipients if the password shall always be needed.
The result is post-quantum if the keys of all recipients are; otherwise the program warns.

Decrypted contents appear only after the whole message was checked, so a damaged or forged
file never leaves a half-written result.

## Care

    keymanager pgp expire me@example.org --expires 2y
    keymanager pgp add-name me@example.org "Me <me@work.example>"
    keymanager pgp rotate-encryption me@example.org     # new subkey; old messages still open
    keymanager pgp add-login me@example.org           # subkey that logs in over SSH
    keymanager pgp export me@example.org --ssh        # its line for authorized_keys

After a change, give the public key to others again. If GnuPG uses the agent of Key Manager, run
`keymanager agent gnupg setup --save`, so that it learns of the change.

Once the agent knows a key with a login subkey, it offers the subkey to SSH programs. Login
subkeys are not post-quantum, because SSH and OpenPGP have different algorithms for that.

### Revoke a key

    keymanager pgp revoke me@example.org --reason superseded
    keymanager pgp revoke me@example.org --prepared
    keymanager contacts publish me@example.org --server keys.openpgp.org

In the window, *Revoke* offers both ways, if the key has a prepared revocation.

This cannot be undone. The first command needs the passphrase. The second one does not: it uses the
revocation that was prepared together with the key, which gives no reason. Then tell others, by
publishing the key or by sending them the output of `keymanager pgp export`. Keep the key, because it
still opens old messages.

The prepared revocation is in the folder `openpgp/revocation` of the data of the program, on Linux
`~/.local/share/keymanager/openpgp/revocation/FINGERPRINT.asc`. It stays there when you delete the key,
and it is in every [backup](backup.md). Print it or copy it to a safe place as well. If you have only
that file, and the public key, import both with `keymanager pgp import FILE`. Whoever has the file can
revoke your key, so keep it private.

A key can also name somebody else who may revoke it. The program shows such a revocation as a note
only, because it cannot check it. Ask the owner of the key.

## GnuPG

    keymanager pgp gnupg list
    keymanager pgp gnupg import FINGERPRINT --secret
    keymanager encrypt report.pdf --password --for-gnupg

GnuPG 2.4 and 2.5 can neither read the post-quantum messages of the OpenPGP standard nor use such
keys. Version 2.5 has post-quantum keys of its own, in a format that only GnuPG knows. For people who
use GnuPG, create a second key with `--algorithm gnupg-compatible`. If GnuPG is installed here and
cannot use the new keys, yours are of that kind too, unless you choose another. A warning tells if
the GnuPG here cannot use the kind that you chose.

Keys on the curves secp256k1 and brainpoolP512 stay in GnuPG. `sign`, `verify` and `decrypt`
let GnuPG do the work with them, and so does `encrypt --sign`. GnuPG 2.5 itself only signs with
keys on secp256k1, so messages for such a key need GnuPG 2.4. Older kinds, such as DSA and
ElGamal, can be imported and used, with a warning to replace them.

### Use your keys in programs that need gpg

Programs such as `pass`, git and some mail programs run `gpg`, which asks its agent for
everything secret. The agent of Key Manager can take that place (not on Windows), so that
they use your keys without a copy of them in GnuPG:

    keymanager agent gnupg setup           # shows what would change
    keymanager agent gnupg setup --save

GnuPG gets the public half of each key whose secret you have, and trusts those that are your
own. Then turn its agent off and start that of Key Manager again; the program shows the
commands for your situation. `keymanager agent status` says whether it worked, and
`keymanager agent gnupg undo` ends it.

- The agent asks for the passphrase at the first use. The first time that it opens a message
  after a signature, or the other way round, it asks for your approval. It forgets keys as
  described in [When it forgets keys](git-signing.md#when-it-forgets-keys).
- Scripts can send the passphrase themselves, with `gpg --batch --pinentry-mode loopback`. That
  counts as your approval.
- Keys that GnuPG has itself keep working. The agent of Key Manager starts that of GnuPG
  behind it and passes on what concerns those keys and new ones.
- Do you log in with SSH keys from GnuPG? Then run `keymanager agent join` with the socket that
  `gpgconf --list-dirs agent-ssh-socket` shows, and [let SSH programs use the agent of Key
  Manager](ssh.md). It gets these keys from the agent of GnuPG behind it.
- Keys on an [OpenPGP card](hardware.md#use-them-through-the-agent) that Key Manager knows work
  as well, after you typed the PIN.
- With systemd, `keymanager-agent-gnupg.socket` starts the agent when `gpg` needs it, see
  [Start it when you log in](git-signing.md#start-it-when-you-log-in).
- Run the setup again after you created or changed a key, for example its end date. GnuPG has a copy
  of the public half, which does not change by itself.
- `keymanager agent lock` also stops `gpg`, for your keys and for those of GnuPG. But the agent of
  GnuPG behind it does not know of the lock. A program of yours that looks for its socket can still
  use the keys that GnuPG has unlocked.
- If the restricted socket below cannot be used, only programs on other computers notice, and
  `keymanager agent status` says why. If nothing works, `gpg` gets an error at once.
- GnuPG gets an imported key without trust, because somebody may have sent it to you. If it
  is yours, confirm this with `keymanager pgp claim KEY` and run the setup again. A trust that
  you chose in GnuPG itself stays as it is.
- While no agent runs, `gpg` starts its own, which then has the place. Key Manager never
  pushes it aside: end it with `gpgconf --kill gpg-agent`, and start the agent again.

To use your keys on another computer, forward the restricted socket. In `~/.ssh/config`:

    RemoteForward /run/user/1000/gnupg/S.gpg-agent /run/user/1000/gnupg/S.gpg-agent.extra

`gpgconf --list-dirs` shows the right paths on both computers. Through this socket, a program
can only sign and decrypt, and you approve each use.

### Use post-quantum keys in programs that need gpg

The program `gpg` itself does not know such keys, so the agent cannot help there. Let the
program call `km-gpg` instead, which is installed next to `keymanager`. For `pass`, put it
first in the search path under the name `gpg2`:

    mkdir -p ~/.local/lib/km-gpg
    ln -s "$(command -v km-gpg)" ~/.local/lib/km-gpg/gpg2
    alias pass='PATH=~/.local/lib/km-gpg:$PATH pass'

Some packages of `pass`, such as that of Nix, choose the program themselves. There, replace the
package that it uses, for example with `pass.override`.

`km-gpg` signs (`--detach-sign`, `--sign`, `--clearsign`), checks, encrypts, decrypts, and lists
keys with `--with-colons`. An option that it does not know, and a key that is not in Key
Manager, lead to the real `gpg`. So a message is encrypted here only if all recipients are.

- It finds a key by its fingerprint or key ID, a whole mail address, whole words of the name,
  or a complete user ID. So `ann@example.org` never finds `joann@example.org`, and the real
  `gpg` is asked instead. Other commands of Key Manager also accept a part of a name.
- If several keys match, it stops. Name the fingerprint then.
- It encrypts only for your own keys and those that you
  [confirmed](contacts.md), unless the program says `--always-trust`. An address counts only if you
  gave it to the contact. Add a second one with
  `keymanager contacts add NAME --address ADDRESS`.
- With `--batch`, it does not ask for a passphrase. The agent asks if it knows the key: add the
  key with `keymanager agent add --pgp KEY`, or set `offer_keys`.
- It withholds the contents of a message whose signature is wrong. `gpg` only warns.

## Keys of other people

See [Contacts](contacts.md).
