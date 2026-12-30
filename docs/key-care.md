# Key care

## Health

    keymanager keys health
    keymanager keys health --fix

This finds keys that are weak, in an outdated format, unprotected, readable by others, damaged, or about to expire,
and says what to do. It looks at your SSH keys and authorities, OpenPGP keys, certificates,
and keys for age and minisign. `--fix` corrects file permissions and missing public key files, nothing else. The
section *Key health* shows the same. `keymanager health` is something else: it checks which
programs, such as OpenSSH, are installed.

In scripts, `keys health` ends with 3 if it finds something serious. Lesser findings end with 0.

## Replace an SSH key

    keymanager keys rotate id_old
    keymanager keys rotations                          # what is not finished
    keymanager keys rotate id_old --finish

The first command creates a new key, installs it on the hosts of your configuration and tests
the login. It asks before each connection. If a server cannot be reached, run it again later.
`--finish` then removes the old key from each server, only after a login with the new one alone,
and retires it here. `--host` adds a server and `--skip` leaves one out.

`keymanager keys cancel-rotation id_old` stops; both keys stay.

For other keys: `keymanager pgp rotate-encryption KEY` adds a new subkey for encryption, and
`keymanager pgp revoke KEY` withdraws a key for good.

## Activity

    keymanager log show --last 20
    keymanager log show --filter backup

The program notes what it did, on this computer only, without secrets or contents. The
settings turn this off, and `keymanager log clear` deletes the entries.
