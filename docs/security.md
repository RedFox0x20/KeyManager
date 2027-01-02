# Security

## How secrets are kept

- Private files belong to you alone (mode 0600, or an access list on Windows). They are
  written in full under another name and then put in place, so a crash leaves no half file.
- Your password protects the key in the file. There is no master password, and nobody can
  recover a password.
- The agent keeps unlocked keys only in memory. It forgets them after 4 hours, and
  also when the screen is locked or the computer sleeps, unless you
  [choose otherwise](git-signing.md#when-it-forgets-keys). It then still knows the public
  half of your keys, and asks for the password at the next use. The same holds for the PIN of
  an OpenPGP card.
- The agent never hands out a private key. To open a message, it hands out the key of that
  message alone.
- Decrypted contents are written after the whole message was checked.
- Passwords are never arguments of a command, because other programs could see them.
- The password of a server goes only to OpenSSH, for one login. Between the window and OpenSSH, it
  passes through a private folder that other users cannot open, and it is never written to a file.
  A password for *Connect* waits there until the terminal fetches it, once and for two minutes at most.
  It goes only to the account that you chose, not to servers on the way.
- Other programs are started with separate arguments. A shell only runs a few fixed scripts, which
  are [for servers](https://github.com/RedFox0x20/KeyManager/tree/master/crates/km-ssh/src/scripts)
  and [for the agent](https://github.com/RedFox0x20/KeyManager/tree/master/crates/km-agent/src/scripts).
  Names, keys and passwords are never put into their text. Commands that you choose yourself, and
  the terminal that opens on macOS, can use a shell too.
- A secret that you copy in the window stays out of the history of the clipboard. It is removed
  after 60 seconds, and when the program ends. Where that is not possible, the window says so: then
  copy something else after you used it.
- Passwords that you typed in the window are erased when you open another page. Before the window
  closes, it asks if work is running or if the secrets of a new backup are still shown.

## What the activity log contains

The [activity log](key-care.md#activity) has the whole command of each program that Key Manager starts.
Only you can read the file, and it is not in backups. So that it can be shown to others, `[hidden]`
stands for:

- values of options whose name sounds like a secret, such as `--passphrase`. Key Manager never
  uses these itself, but other programs can give them to `km-gpg`.
- passwords in addresses such as `https://user:password@host`
- all arguments that you configured for a program of yours: for the terminal, and for the program that
  changes the DNS for a certificate
- comments and other text for a message, and arguments with several lines, that others give to `km-gpg`
- variables, except for a few harmless ones such as `GNUPGHOME`

What a program got as its input, and what it answered, is never in the log. Names of files, hosts, users
and keys are. A program that is started by another one, such as `ssh` by `git`, is not in the log. On macOS and
Windows, the agent looks every 10 seconds whether the screen is locked; that is there only once.

## The network

The program connects only when you ask for it, and names the server first. It has no
telemetry and does not look for updates. The keys and hosts you use are not sent anywhere.

## Post-quantum algorithms

A large quantum computer could break the classical algorithms of today. Data that someone
records now could be read then, which is why encryption should change first. The new
algorithms are younger and less tested. Wherever the format allows it, the program therefore
combines both kinds, and an attacker must break both.

The badge next to an algorithm says where you stand:

| Badge | Meaning |
|---|---|
| Post-quantum | only new algorithms |
| Hybrid | a new and a classical one together |
| Classical | not secure against a quantum computer |

Some classical algorithms have to go sooner than others. In December 2026, US agencies and NIST asked
everyone to replace elliptic curves below 384 bits, such as Ed25519, X25519 and P-256. NIST no longer
allows new signatures with them after 2027. Where you choose such an algorithm, the badge *Advisory*
leads to what they say. [Key health](key-care.md#advisories) lists such keys as a warning.

## Outdated algorithms

Old keys, files and messages can still be opened, always with a warning, so that you can move
to something better. The program does not create them. These are the limits:

- **SHA-1** in signatures is refused, since others can forge such signatures. `--allow-sha1`
  accepts it for one check. MD5 and RIPEMD-160 are always refused.
- **Certificates with RSA keys of 1024 to 2047 bits** only open old messages. Their signatures
  are refused, unless `--allow-short-rsa` accepts them for one check. Shorter keys do nothing.
- **`ssh-rsa` with SHA-1** is signed by the agent only if a program asks for exactly that, for
  logging in to an old server. The agent says so in its question, status and log.
- **DSA keys with 1024 bits** sign with SHA-1 through the agent, since `gpg` chooses that for
  them. The same warnings apply, and programs on other computers never get such a signature.
- **3DES** is used only to open old messages and keys.
- **Weak keys**, such as RSA below 3072 bits or DSA, are listed in [Key health](key-care.md).

The program trusts the authorities that your system trusts. Whoever can change that list, such
as an administrator, can thereby vouch for certificates here too. You can
[turn this off](certificates.md#whom-the-program-trusts).

## Limits

- **A program that runs as you can do what you can.** It can read your files, record
  keystrokes, and ask the agent for signatures. Approval for each use helps, but the name of
  the requesting program is only information, not proof.
- **Typed passwords** pass through the memory of the graphical toolkit. They are erased as
  far as possible, but copies cannot be ruled out.
- **The memory of the agent** is kept out of crash reports, and on Linux other programs of
  yours cannot read it. This does not stop the administrator.
- **Swap and hibernation** can write memory to the disk. The service for systemd keeps the
  agent out of the swap space, and so does the agent itself if the system lets you lock
  unlimited memory. Otherwise `keymanager agent status` warns on Linux when the swap space is
  not encrypted. Nothing helps against hibernation but an encrypted disk.
- **On macOS and Windows** the agent looks every 10 seconds whether the screen is locked. Nobody has
  tried this on a real computer yet, so do not rely on it: use `keymanager agent lock`, or stop the
  agent, before you leave.
- **On Linux** the agent notices a locked screen only if logind knows of it, see
  [When it forgets keys](git-signing.md#when-it-forgets-keys).
- **`keymanager agent lock`** does not lock other agents. If the agent stands in for that of GnuPG,
  the one of GnuPG runs behind it, and a program of yours can still find its socket.
- **After an update**, the old agent runs until you [start it again](updates.md#update). Corrections
  take effect only then.
- **Agent forwarding** lets the administrator of the other computer use your keys while you are
  connected, within the limits you set. A key that needs approval asks each time then, also if
  you have already allowed it here, and OpenPGP keys neither sign nor open messages from there,
  but their subkeys for logging in work like SSH keys. The only exception is the socket for
  other computers that [stands in for
  GnuPG](openpgp.md#use-your-keys-in-programs-that-need-gpg): if you forward it, each use needs
  your approval. The agent recognises such a connection only with OpenSSH 8.9 or newer here.
- **Signatures with an unknown condition** cannot be checked, and the program says so. If only GnuPG
  can open the message, it reports such a signature as wrong.
- **Revoked by somebody else:** if the owner of an OpenPGP key allowed another person to revoke it,
  such a revocation is shown as a note. The program cannot check it, and goes on using the key.
- **An authority with a new key:** a revocation list signed with the new key does not count for
  certificates signed with the old one. The program then says that nothing is known about a revocation.
- **Backslashes** in values of the SSH configuration are taken as they are, although OpenSSH gives
  some of them a meaning. Check such lines with `ssh -G HOST`.
- **Deleting a file** does not erase it from backups, snapshots or flash storage.
- **The program has not been reviewed** by an independent party. Its results are tested
  against OpenSSH, GnuPG, Sequoia and OpenSSL, which finds mistakes in formats but not every
  weakness.
- **Nine libraries are used before their final release**, because no final one has what is needed:
  `cms`, `cmpv2`, `crmf`, `pkcs12`, `x509-tsp`, `ed448-goldilocks`, `x448`, `sha1-checked` and
  `ssh-agent-lib`. Except for the last two, they are for certificates, S/MIME and rare kinds of keys.
- The default key type for SSH and post-quantum OpenPGP are recent. Keep a classical key for
  systems that you cannot do without.

## What was tested

| System | How |
|---|---|
| Linux | automatic tests of everything, with the programs that it works together with |
| macOS | some automatic tests, and a person tried earlier builds |
| Windows | some automatic tests, and virtual machines. Nobody used it on a real computer |

Forgetting keys when the screen is locked counts as untested on macOS and Windows.
Security keys and cards were only [simulated](hardware-test.md). The packages for Linux were not
installed on real systems. The [test plan](test-plan.md) lists what to try by hand.

## Report a problem

[SECURITY.md](https://github.com/RedFox0x20/KeyManager/blob/master/SECURITY.md) says how to report a
weakness in private.
