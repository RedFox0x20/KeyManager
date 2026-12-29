# Signing in git

    keymanager git setup --ssh-key id_work            # only shows the changes
    keymanager git setup --ssh-key id_work --save
    keymanager git test                               # signs a commit that is not kept

Programs that need more of `gpg` than signing and checking get it too: `km-gpg` also
[encrypts and decrypts](openpgp.md#use-post-quantum-keys-in-programs-that-need-gpg). `km-gpg`
and `km-gpgsm` leave everything else, and all keys that are not in Key Manager, to the real
`gpg` and `gpgsm`.

Git has to know your address first: `git config --global user.email me@example.org`.

In the window, the section *Git signing* does the same. From then on, git signs every commit
and tag. To set up a single repository, or to sign with OpenPGP, see
`keymanager git setup --help`.

A certificate works too, and git then uses the format of S/MIME:

    keymanager git setup --certificate me --save

If your git configuration is read-only, use the home-manager module described in
[Packages](packages.md), or copy the options that the program shows.

## The agent

The agent keeps unlocked keys in memory, so that git does not ask for the passphrase each
time. Signing with an OpenPGP key starts it when needed. For other keys, start it yourself:

    keymanager agent start                            # in the background, until `agent stop`
    keymanager agent add id_work --only git

This allows the key only for git. The agent asks for your approval when a program uses the key
for the first time. The window has the same choices. Possible limits:

| Option | Effect |
|---|---|
| `--approval first` | asks at the first use; the approval holds until the agent forgets the key. This is the default |
| `--approval 15` | the approval holds for 15 minutes |
| `--approval ask` | asks for every signature |
| `--approval always` | allows every use without asking |
| `--lifetime 60` | forgets the key after 60 minutes; `never` keeps it while the agent runs |
| `--only git` | refuses other uses, such as logging in |

An approval covers only the program and the purpose that the question named. Another one asks
again. Another computer that you reach with agent forwarding needs your approval each time, also
with `--approval first` or `15`. It gets no OpenPGP signatures.

With `ssh-add`, you choose by its own options, as with the agent of OpenSSH: a key is used without
asking, or asks each time with `ssh-add -c`. `keymanager ssh agent add` and *Add to agent* on the
page SSH keys give the key to the agent that SSH uses now. Key Manager's agent then asks at the
first use; other agents follow their own rules.

The limits stay when another program adds the same key again, as `ssh` does with
`AddKeysToAgent`. To change them, add the key again with `keymanager agent add`.

`keymanager agent lock` stops all use until `unlock`.

### When it forgets keys

You type a passphrase once, and the key is then ready until one of these happens:

- **Its time is over.** This is 4 hours after it was added, unless you chose another time for
  the key. It applies to keys from `ssh-add` and from `AddKeysToAgent yes` in
  `~/.ssh/config` too.
- **You leave.** The agent forgets all keys when the screen is locked or the computer sleeps.
- **You delete its file.** The agent then does not know the key any more. This does not apply
  to keys from `ssh-add`.
- The agent stops.

In the first two cases, the agent still knows which key it was and with which limits. It asks
for the passphrase when a program needs the key again. Your approvals are forgotten too. Only
keys from `ssh-add` have to be added again, because the agent does not know their file.

The question for a passphrase names the program and the purpose. So with `--approval first`,
typing it counts as your approval for them. A key without a passphrase would return by itself, so
the agent asks whether the program may use it. If nobody can be asked, it refuses.

An OpenPGP key gets into the agent by itself: when git asks for its passphrase, the agent keeps
the key. If no agent is running, for example after a restart of the computer, signing starts
one. You have just typed the passphrase, so nothing more is asked while the agent keeps the
key. With `keep_openpgp = false`, neither happens. The PIN of an [OpenPGP
card](hardware.md#use-them-through-the-agent) is treated like the passphrase.

All of this is in *Settings*, or in the [settings file](customising.md#the-settings-file):

```toml
[agent]
forget_after_minutes = 240  # 0 keeps keys while the agent runs
forget_on_lock = true
keep_openpgp = true         # after you typed the passphrase for git
offer_keys = false          # offer all your keys from the start
gnupg = false               # let gpg use this agent
```

Changes apply to an agent that is running. A new time counts for keys that are added later, and
`gnupg` when the agent starts the next time. With `offer_keys`, you do not add keys at all: the
agent offers those of Key Manager, and asks for the passphrase at the first use. It asks for
your approval if there is no passphrase, or when another program uses the key. Servers accept
only a few attempts, so with many keys, name the right one with `IdentityFile`.

`keymanager sign` and `keymanager decrypt` use an OpenPGP key in the agent too. A key that the
agent keeps for git can therefore also open messages until it is forgotten.

On Linux, the agent learns about the screen lock from logind. The lock has to be known there:
GNOME and KDE tell it, and so does `loginctl lock-session`. A program such as `hyprlock` or
`swaylock` that you start directly does not. Without logind, `keymanager agent status` says
that the lock cannot be noticed.

On macOS and Windows, the agent looks at the screen every 10 seconds. This was not tried on a
real computer yet.

SSH programs and git with SSH keys use the agent once your shell knows about it. Put this
line into the start file of your shell, such as `~/.bashrc`:

    eval "$(keymanager agent start)"

It starts the agent unless it is running already, so all your shells share one. If a service
starts the agent, use `agent env` instead, which only prints where the agent is.

The agent stays when you close the terminal. It can show its questions in a window only if it
was started inside of the desktop. On a text console or through SSH, let it ask in your
terminal instead:

    keymanager agent terminal          # until you close the terminal, or `--off`

This is enough for programs that you start in the same terminal, such as `ssh` and `git`. At
the prompt of a shell, the agent does not ask, since the shell would read the passphrase. For
questions from programs elsewhere, such as an editor or a second login, give the agent a
terminal of its own:

    keymanager agent terminal --wait   # until Ctrl+C, or until the agent stops

A simple shell without line editing, such as `dash`, cannot be told apart from a program that
waits for you. If you use one, choose its terminal only with `--wait`.

Without a window or terminal to ask in, it refuses keys that need a passphrase or approval, and
`agent add` and `agent status` say so. On a server or for scripts, add a key with
`--approval always`.

If you already use another agent, see
[Together with other agents](ssh.md#together-with-other-agents).

### Start it when you log in

It is off by default. Git with OpenPGP keys does not need it, see above.

- **Linux:** a user service, see below
- **NixOS and home-manager:** the option `programs.keymanager.agent.enable`, with
  `socketActivation` and `gnupg` for the sockets
- **macOS:** the file `io.keymanager.agent.plist` inside of the application explains how
- **Windows:** put a shortcut to `start-agent.vbs` into the startup folder

#### Linux

With systemd:

    systemctl --user enable --now keymanager-agent.service

This starts the agent with the desktop. On a computer without one, or if your desktop does not
start `graphical-session.target`, use this instead:

    systemctl --user add-wants default.target keymanager-agent.service
    systemctl --user start keymanager-agent.service

Or let the first program that needs the agent start it:

    systemctl --user enable --now keymanager-agent.socket

It then learns about the desktop only if that has already started. For `gpg`, enable
`keymanager-agent-gnupg.socket` and `keymanager-agent-gnupg-extra.socket` too, see
[Use your keys in programs that need gpg](openpgp.md#use-your-keys-in-programs-that-need-gpg).

For other service managers, copy a file from `/usr/share/keymanager/services`. These services
run as your own user, so your system has to be set up for user services first.

OpenRC 0.60 or later:

    install -Dm755 /usr/share/keymanager/services/openrc/keymanager-agent \
        ~/.config/rc/init.d/keymanager-agent
    rc-update --user add keymanager-agent default
    rc-service --user keymanager-agent start

OpenRC hides the display from its services, so the agent would refuse keys that need approval.
This line in `~/.config/rc/rc.conf` lets it open a window:

    rc_env_allow="DISPLAY WAYLAND_DISPLAY XAUTHORITY"

runit, and s6 with the same file. Replace `~/.config/service` with the directory that your own
`runsvdir` or `s6-svscan` watches:

    install -Dm755 /usr/share/keymanager/services/runit/keymanager-agent/run \
        ~/.config/service/keymanager-agent/run

dinit:

    install -Dm644 /usr/share/keymanager/services/dinit/keymanager-agent \
        ~/.config/dinit.d/keymanager-agent
    dinitctl --user enable keymanager-agent

- Stop an agent that you started yourself first. Only one can run.
- OpenRC, runit and s6 start the agent again after `keymanager agent stop`. Stop the service
  instead, for example with `sv down`.
- Services that start before the desktop do not know its display, so the agent refuses keys
  that need approval. In that case, let the desktop run `keymanager agent start` when it
  starts, instead of using a service.
- The AppImage contains no services. Use `keymanager agent start`.

## How others check your signatures

For OpenPGP, give them your public key. For SSH keys, git looks into the file
`~/.ssh/allowed_signers`, which lists addresses with their keys. The setup adds your own.

Websites decide themselves which algorithms they show as verified. If yours does not know
post-quantum keys yet, sign with an Ed25519 key.
