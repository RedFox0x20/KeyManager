# SSH

## Keys

*SSH keys* shows the keys in `~/.ssh`. The files are ordinary OpenSSH files, so `ssh`,
git and other programs use them without Key Manager.

    keymanager ssh list
    keymanager ssh generate id_work
    keymanager ssh import /path/to/key --name id_old
    keymanager ssh passwd id_work

`keymanager ssh public id_work` prints what a server or website needs. To replace a key
everywhere, see [Key care](key-care.md#replace-an-ssh-key).

The usual key type, `ssh-mldsa44-ed25519`, needs OpenSSH 10.6 or compatible software
on both sides. For older servers, create an Ed25519 key as well.

## Hosts

*Hosts* lists the servers in your SSH configuration. You can open a session in your
terminal, test the login, and install a key.

    keymanager ssh host list
    keymanager ssh host deploy-key server --key id_work
    keymanager ssh host test server

The test also tells whether the connection uses a post-quantum key exchange.

## Configuration

*SSH config* edits `~/.ssh/config`. Comments and options that the program does not know
stay as they are. Nothing is written until you save, and every save first makes a copy
in `~/.ssh/backups`.

    keymanager ssh config set server User me          # only shows the change
    keymanager ssh config set server User me --save
    keymanager ssh config backups

If the file is read-only, for example because home-manager made it, the program does not
replace it. You can then:

- copy the configuration as home-manager options, or
- keep your own hosts in `~/.ssh/keymanager.conf` with `--file hosts`. SSH reads it after
  you add `Include ~/.ssh/keymanager.conf`; the home-manager option
  `programs.keymanager.ssh.include` does that.

## Certificates for people and hosts

With an SSH certificate authority, servers trust the authority instead of a list of keys,
and people no longer confirm unknown host keys. Certificates end by themselves.

    keymanager ssh-ca create staff
    keymanager ssh-ca setup staff --hosts "*.example.org"   # lines for servers and users
    keymanager ssh-ca user staff --key id_work --principal alice --valid 7d
    keymanager ssh-ca host staff --key ssh_host.pub --name server.example.org
    keymanager ssh-ca issued staff
    keymanager ssh-ca revoke staff --certificate stolen-cert.pub
    keymanager ssh-ca revocation-list staff                 # copy this file to the servers

The first certificate lets `id_work` log in to the account `alice` for a week. The section
*SSH certificates* does the same.

If you do not have the certificate any more, or another computer may have issued more of
them, use `--key`: it revokes all certificates for a public key. After restoring a backup
that is older than a revocation on another computer, revoke that certificate again.
Servers refuse a certificate only once they have the new revocation list.

## Replacing a key

*Key health* and `keymanager keys rotate id` replace a key on all servers that use it.
They read `~/.ssh/config` with all files that it includes.

- Parts that can apply to other servers, such as `Host *` or `Match user me`, are listed.
  The old key stays until you say that no other server needs it. In scripts, that is the
  option `--accept-unresolved`.
- If a key may run only one command (`command=` in `authorized_keys`), nothing is sent
  with it, and you get instructions for changing the server yourself. A `ForceCommand` in
  the settings of the server cannot be seen beforehand, so for such servers use `--skip`.
