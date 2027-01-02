# SSH

## Keys

*SSH keys* shows the keys in `~/.ssh`. The files are ordinary OpenSSH files, so `ssh`,
git and other programs use them without Key Manager.

    keymanager ssh list
    keymanager ssh generate id_work
    keymanager ssh import id_old /path/to/key
    keymanager ssh passwd id_work

`keymanager ssh export id_work` prints what a server or website needs. To replace a key
everywhere, see [Key care](key-care.md#replace-an-ssh-key).

If your OpenSSH supports it, a new key has the post-quantum type `ssh-mldsa44-ed25519`. It needs
OpenSSH 10.6 or compatible software on both sides. For older servers, create an Ed25519 key as
well. With an older OpenSSH here, new keys are of the type Ed25519. You can still choose another
type, for example for another computer. A warning then tells that the OpenSSH here cannot use it.

OpenSSH 10.4 and 10.5 only have an experiment with a similar name,
`ssh-mldsa44-ed25519@openssh.com`. Its keys have another format, so these versions count as older
ones.

A name can contain spaces. Put it in quotes: `keymanager ssh export "my key"`.

Keys in an older format, such as `BEGIN RSA PRIVATE KEY`, work with a warning.
`keymanager ssh convert id_old` gives them the current format, see
[Coming from OpenSSH](migration.md#ssh-keys-in-an-older-format).

## Hosts

*Hosts* lists the servers in your SSH configuration. You can open a session in your
terminal, test the login, and install a key.

*Connect* asks as which user you want to log in, and suggests the one from your configuration. The
password is optional. Leave it empty to log in with a key or a certificate; if the server wants a
password after all, the terminal asks for it. If you enter one, it is tried before your keys, and
only once. On Windows, only the terminal asks for the password. On the command line:

    keymanager ssh host connect server --user admin

*Add host* sets up a server for the first time. *Direction* at the top says who can log in to whom
with a key: this computer to the server, both, or only the server to this computer. Below are the two
directions, side by side or, in a narrow window, one after the other. Each has its own address, user
name, port, name in the configuration and key:

- **The key from this computer to the server** logs you in there. A new one is offered, named after
  the server, such as `id_web`. You can also choose one that you have. *No key* only adds the server
  to your SSH configuration.
- **The key from the server to this computer** logs it in here, see [Both ways](#both-ways). It is
  created on the server, never leaves it, and is named after this computer. *Existing key* uses one
  that the server has. The user name is that of your account here, as this account gets the key.

If only the server shall log in here, no key from this computer is installed. Key Manager logs in once
with what works, such as a key that you have set up before, or your password. A server that is in your
SSH configuration already stays as it is there.

If you leave the password of a key empty, the key has none, and whoever gets its file can use it.
Below each key, you see which lines change in which files, here and on the server.

Key Manager keeps the hosts that it adds in `~/.ssh/keymanager.conf`, see
[Configuration](#configuration). If one of them is there already, it is updated.

The server needs no entry in the configuration beforehand. On the
command line, use the address, and `--port` if it is not the usual one:

    keymanager ssh host deploy-key me@server.example.org --port 2222 --key id_work --both-ways

The key is installed first. If the server is new, or wants your password, the same window asks you.
OpenSSH gets the password for this one login, and it is not stored. The server is added to
your SSH configuration only after the installation has worked. If it fails, or you refuse a question,
nothing is added and you can try again. On Windows, the questions appear in small windows of their own.
To add a server without a key, for example
because its administrator has to install it, choose the direction to the server and *No key*.

    keymanager ssh host list
    keymanager ssh host deploy-key server --key id_work
    keymanager ssh host test server

Most servers tell which kinds of keys they accept. If yours does not accept the kind of this key,
a warning says so. The key is installed anyway, and works once the server is upgraded.
After the installation, the server is asked whether it accepts the key. If it does not, you are
told, and `deploy-key` ends with 1.

If a server does not answer, nothing was sent to it. Check that it is on, that its SSH server
runs, and that its firewall allows SSH. On a Mac, these are *Remote Login* under General > Sharing,
and *Block all incoming connections* in the options of the firewall.

The test also tells whether the connection uses a post-quantum key exchange. It passes
as soon as the login with a key succeeds, also on servers without a shell, such as github.com. If
the server accepts a key that is locked, you are asked for its password: in a small window, or in
the terminal if you use `ssh host test`. With `--batch`, nobody is asked, and the result is that the
login was not completed.

A host stays in your SSH configuration when you delete its key. *Hosts* then marks it with
*Key missing*, and `keymanager ssh host list` names the file. Choose another key with *Edit
hosts*, or use *Remove host*. It shows the lines that go, and copies the file to
`~/.ssh/backups` first. On the command line:

    keymanager ssh config remove-host server          # only shows the change
    keymanager ssh config remove-host server --save

### Removing keys from a host

*Manage keys* in *Hosts* logs in and lists every key in `~/.ssh/authorized_keys` of your account
there. Keys of this computer have their name, and the others are marked as not from this
computer. You can remove both, also a key whose file you have already deleted here. On the
command line, name the keys, or leave `--key` out to choose from the list:

    keymanager ssh host keys server
    keymanager ssh host remove-key server --key id_work
    keymanager ssh host remove-key server --key SHA256:…
    keymanager ssh host remove-key server

- You are warned if the key is the one that logs in now, or if no key would be left.
- The command line prints the lines that it removed, so that you can add them again.
- Lines for certificate authorities, and those that are not understood, stay.
- Only this list is shown and changed. If the server reads other lists, and one of them still has
  the key, you are told where.
- If the login needs a password, the window offers to go on in the terminal.

The list also has the host's own keys that can log in to this computer, see
[Both ways](#both-ways). Removing one changes only `~/.ssh/authorized_keys` here. If you also
want the key to be deleted on the host, select that too. It cannot be undone, and the host may use
the key for other servers.

    keymanager ssh host remove-key server --both-ways
    keymanager ssh host remove-key server --both-ways --delete-remote

The first command works even if the host is gone, for keys that Key Manager let in. It finds
them with the [activity log](key-care.md#activity), so not if that was off or cleared.

### If the key of a server is new or changed

A server has a key too. OpenSSH remembers it, and so notices if somebody else answers in its place.
The test tells three cases apart:

- **New:** you were never connected to this server. Compare the fingerprint with the one that the
  administrator gives you. If it is the same, connect once with `keymanager ssh host connect server`
  and accept it.
- **Changed:** the server was set up again, or somebody is between you and the server. Do not go on.
  Ask the administrator for the fingerprint of the new key, for example by telephone. Only if it is
  the one that you see, forget the old key and connect again.
- **Revoked:** do not log in there, and ask the administrator.

These commands show what OpenSSH remembers, and forget the keys of one server:

    keymanager ssh host known-keys server
    keymanager ssh host forget-key server

In the window, use *Test* on the page *Hosts*. If the key changed, *Forget the old key* is below the
result.

`forget-key` changes `~/.ssh/known_hosts` and first makes a copy in `~/.ssh/backups`. Lines of the
system, and those about authorities or revoked keys, stay.

### Both ways

With *Both ways* in *Hosts*, or the option `--both-ways`, your account on the host can
also log in to this computer. For a new host, choose it in the form of *Add host*, or of
*Set up* for a Tailscale device.

    keymanager ssh host deploy-key server --key id_work --both-ways
    keymanager ssh host deploy-key server --key id_work --both-ways --remote-name id_laptop

- Each direction has its own key. The host uses its key in `~/.ssh`. If it has none, or only a
  copy of a key from this computer, one is created there, with your default algorithm if the
  host knows it, and otherwise with Ed25519. The private key never leaves the host.
- If a key has to be created on the host, it gets the file name and the password from the form in
  the window. On the command line, you are asked for them. Leave them empty there for the usual name
  and for no password. This password is independent of the one of your key here. If you choose a
  name, in the window or with `--remote-name`, only a key with this name is used, even if the host
  has others.
- In scripts, `--remote-passphrase-file` reads the password from a file. Without a terminal or
  with `--batch`, nobody is asked, and a new key has no password unless you name such a file.
- A key that exists on the host keeps its password. To change it, run `ssh-keygen -p` there.
- The window also adds this computer to `~/.ssh/keymanager.conf` on the host, so that `ssh NAME` is
  enough there. Check its *Address* there: it is the name of this computer, or its address in your
  Tailscale network, and the host has to reach it. Empty means that nothing is added. If `~/.ssh/config`
  there does not include this file yet, it gets the line `Include ~/.ssh/keymanager.conf`. If it is
  read-only, you are asked to add the line yourself. An entry of the same name in `~/.ssh/config`
  stays as it is. Files are copied to `~/.ssh/backups` there before they change.
- OpenSSH tries only keys with usual names by itself. Without such an entry, log in from the host
  with `ssh -i ~/.ssh/NAME`, or add `IdentityFile ~/.ssh/NAME` to the configuration there.
- The public key goes into `~/.ssh/authorized_keys` here, if the SSH server reads that file.
  Otherwise, see [below](#keys-managed-by-nixos-or-an-administrator).
- Whoever controls your account on the host can then log in here as you. The command line
  asks before it does anything, unless you add `--yes`. To undo it, use [*Manage keys*](#removing-keys-from-a-host).
- This computer needs a running SSH server that accepts the type of key. The program does not
  check that, and does not test the way back. On Windows, the server reads another file for
  administrators, so add the line there.

### Keys managed by NixOS or an administrator

An SSH server can take its keys from another place than `~/.ssh/authorized_keys`. NixOS does
that with `services.openssh.authorizedKeysInHomedir = false`, and a key in your home directory
then has no effect. The program looks at `AuthorizedKeysFile` in the settings of the server
before it adds a key, here and on the host. If the key would have no effect, or the list is a
link into the Nix store, nothing is added. Instead, you see what to add yourself, for example:

    users.users."me".openssh.authorizedKeys.keys = [
      "ssh-ed25519 AAAA… me@server"
    ];

The command ends with 1 then, since a step is left. Run it again after rebuilding the system: it
finds the key and confirms that it is accepted. Settings that you may not read count as the
usual ones.

### Devices in your Tailscale network

If [Tailscale](https://tailscale.com) is installed, *Hosts* also lists the devices that it
connects you with. *Set up* adds one to your SSH configuration with a user name and a key,
and can install the key there. As always, you see the change before it is saved.

    keymanager ssh tailscale list                     # --all: also phones and offline devices
    keymanager ssh tailscale add nas --user me --key id_work          # only shows the change
    keymanager ssh tailscale add nas --user me --key id_work --save
    keymanager ssh host deploy-key me@nas.example.ts.net --key id_work

The list comes from the Tailscale service on your computer; no server is asked. A device
marked *Tailscale SSH* lets people in by the rules of the network, so it needs no key.

## Configuration

Key Manager adds hosts to a file of its own, `~/.ssh/keymanager.conf`. `~/.ssh/config` only needs
this line at its top, so that OpenSSH reads them:

    Include ~/.ssh/keymanager.conf

The window adds it when it starts for the first time, and the command line when it first saves a
host. This is the only change that Key Manager makes to `~/.ssh/config` by itself. If you remove the
line, it is not added again.

If `~/.ssh/config` is read-only, for example because home-manager made it, add the line yourself. The
window shows it when you add a host. With home-manager, use `programs.keymanager.ssh.include = true`.

*SSH config* edits both files. Comments and options that the program does not know
stay as they are. Nothing is written until you save, and every save first makes a copy
in `~/.ssh/backups`.

For each host, *Keep key in the agent* sets `AddKeysToAgent`: after you typed the password of its key,
the agent of SSH keeps the key for that time. *Usual time* leaves it to the agent, and the one of Key
Manager has [its own setting](git-signing.md#when-it-forgets-keys).

    keymanager ssh config add-host server HostName=server.example.org --save
    keymanager ssh config set server User me          # only shows the change
    keymanager ssh config set server User me --save
    keymanager ssh config backups

`set`, `unset` and `remove-host` change the file that has the host. The other commands are about
`~/.ssh/config`, or with `--file hosts` about `~/.ssh/keymanager.conf`.

A backslash in a value has no special meaning for the program, while OpenSSH reads some as the start
of `\"` or `\\`. Edit such a line by hand, and check it with `ssh -G server`.

The program does not replace a file that is read-only. For such a `~/.ssh/config`, *SSH config* and
`keymanager ssh config nix` show its contents as home-manager options.

## Certificates for people and hosts

With an SSH certificate authority, servers trust the authority instead of a list of keys,
and people no longer confirm unknown host keys. Certificates end by themselves.

    keymanager ssh-ca generate staff
    keymanager ssh-ca setup staff --hosts "*.example.org"   # lines for servers and users
    keymanager ssh-ca user staff --key id_work --principal alice --expires 7d
    keymanager ssh-ca host staff --key ssh_host.pub --name server.example.org
    keymanager ssh-ca issued staff
    keymanager ssh-ca revoke staff --certificate stolen-cert.pub
    keymanager ssh-ca revocation-list staff                 # copy this file to the servers

A post-quantum authority needs OpenSSH 10.6p2 or newer on servers and clients. If your own
OpenSSH does not accept one, as version 10.6p1 of macOS, new authorities get an Ed25519 key.
To use a post-quantum authority with 10.6p1 nevertheless, add this line to `sshd_config` on the
servers, and to `~/.ssh/config` on computers that check the certificates of servers:

    CASignatureAlgorithms +ssh-mldsa44-ed25519

The first certificate lets `id_work` log in to the account `alice` for a week. The section
*SSH certificates* does the same.

If you do not have the certificate any more, or another computer may have issued more of
them, use `--key`: it revokes all certificates for a public key. After restoring a backup
that is older than a revocation on another computer, revoke that certificate again.
Servers refuse a certificate only once they have the new revocation list.

## Together with other agents

Programs talk to one SSH agent only, the one that `SSH_AUTH_SOCK` names. So that you do not
have to choose, the agent of Key Manager can offer the keys of your other agents too, for
example those of OpenSSH, GnuPG or GNOME:

    keymanager agent join                 # the agent that you use now
    eval "$(keymanager agent start)"      # from now on, use that of Key Manager
    keymanager agent status               # its own keys, and the other agents

`keymanager agent leave SOCKET` ends this. In the window, it is in the section *Agent*.

- The other agent keeps its keys and decides about their use. Approval, purposes and time
  limits of Key Manager apply only to the keys that you added to its own agent.
- While Key Manager's agent is locked, it does not offer the other keys either. They can
  still be used through the other agent, which knows nothing of the lock.
- When the screen is locked, Key Manager forgets only the keys in its own agent.
- `ssh-add` works as usual. [Security keys and PKCS#11 tokens](hardware.md#use-them-through-the-agent)
  work too, on Windows only with another agent that accepts them. `ssh-add -D` empties all.
- To log in with keys of GnuPG, put `enable-ssh-support` into `gpg-agent.conf`. GnuPG does not
  remove keys on request: delete them from its file `sshcontrol`. This also works when Key
  Manager [takes the place of that agent](openpgp.md#use-your-keys-in-programs-that-need-gpg).
- Agents that you start with `eval "$(ssh-agent)"` get a new socket each time, so join them
  again, or start them with a fixed one: `ssh-agent -a SOCKET`.

If the key has a certificate next to it (`id_work-cert.pub`), `keymanager agent add` and
`ssh-add` add both. Certificates from other programs are accepted too.

Programs that you start from the desktop may not know the variable from your shell. This line
in `~/.ssh/config` tells `ssh`, and what uses it, where the agent is:

    IdentityAgent ${XDG_RUNTIME_DIR}/keymanager/agent.sock

It also takes precedence over an agent that was forwarded to this computer.

### Keys for certain hosts only

`ssh-add -h` limits a key to the hosts that you name, also through a connection with agent
forwarding:

    ssh-add -h server id_work                       # only from here to server
    ssh-add -h jump -h "jump>me@server" id_work     # also from jump to server, as me

The hosts have to be in your `known_hosts`. Such a key only logs in; it makes no other
signatures. The limit stays when a program adds the key again without one. It needs OpenSSH 8.9 or
newer here and on every computer on the way, because older versions do not tell the agent where a
connection leads.

## Replacing a key

*Key health* and `keymanager keys rotate id` replace a key on all servers that use it.
They read `~/.ssh/config` with all files that it includes.

- Parts that can apply to other servers, such as `Host *` or `Match user me`, are listed.
  The old key stays until you say that no other server needs it. In scripts, that is the
  option `--accept-unresolved`.
- The same list names the hosts that `ssh` could not check, with its message. This happens
  when it rejects the configuration, for example because of an option it does not know.
  Correct that first, and run the command again.
- The old key has to be gone from all lists that the server reads, not only from
  `~/.ssh/authorized_keys`. If the program finds it in another one, or cannot read them all, it says
  so. The administrator then has to remove it.
- If a key may run only one command (`command=` in `authorized_keys`), nothing is sent
  with it, and you get instructions for changing the server yourself. A `ForceCommand` in
  the settings of the server cannot be seen beforehand, so for such servers use `--skip`.
