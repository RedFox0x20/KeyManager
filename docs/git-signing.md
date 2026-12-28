# Signing in git

    keymanager git setup --ssh-key id_work            # only shows the changes
    keymanager git setup --ssh-key id_work --save
    keymanager git test                               # signs a commit that is not kept

Programs that need more of `gpg` than signing and checking get it too: `km-gpg` and
`km-gpgsm` leave everything else, and all keys that are not in Key Manager, to the real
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

Without an agent, git asks for the passphrase each time. The agent keeps the unlocked key in
memory:

    keymanager agent run                              # until you stop it
    keymanager agent add id_work --only git --approval 15

This allows the key only for git, and asks for your approval at most every 15 minutes.
Possible limits:

| Option | Effect |
|---|---|
| `--approval ask` | asks for every signature |
| `--approval 15` | one approval holds for 15 minutes |
| `--lifetime 60` | forgets the key after 60 minutes; `never` keeps it while the agent runs |
| `--only git` | refuses other uses, such as logging in |

`keymanager agent lock` stops all use until `unlock`.

### When it forgets keys

You type a passphrase once, and the key is then ready until one of these happens:

- **Its time is over.** This is 4 hours after it was added, unless you chose another time for
  the key. It applies to keys from `ssh-add` and from `AddKeysToAgent yes` in
  `~/.ssh/config` too.
- **You leave.** The agent forgets all keys when the screen is locked or the computer sleeps.
- The agent stops.

An OpenPGP key gets into the agent by itself: when git asks for its passphrase and the agent
is running, the agent keeps the key.

All of this is in *Settings*, or in the [settings file](customising.md#the-settings-file):

```toml
[agent]
forget_after_minutes = 240  # 0 keeps keys while the agent runs
forget_on_lock = true
keep_openpgp = true         # after you typed the passphrase for git
```

Changes apply to an agent that is running. A new time counts for keys that are added later.

The agent learns about the screen lock from logind, so this works only on Linux so far. The
lock has to be known there: GNOME and KDE tell it, and so does `loginctl lock-session`. A
program such as `hyprlock` or `swaylock` that you start directly does not. Without logind,
`keymanager agent status` says that the lock cannot be noticed.

SSH programs and git with SSH keys use the agent once your shell knows about it:

    eval "$(keymanager agent env)"

If you already use another agent, see
[Together with other agents](ssh.md#together-with-other-agents).

### Start it when you log in

It is off by default.

- **Linux:** `systemctl --user enable --now keymanager-agent.service`
- **NixOS and home-manager:** the option `programs.keymanager.agent.enable`
- **macOS:** the file `io.keymanager.agent.plist` inside of the application explains how
- **Windows:** put a shortcut to `start-agent.vbs` into the startup folder

## How others check your signatures

For OpenPGP, give them your public key. For SSH keys, git looks into the file
`~/.ssh/allowed_signers`, which lists addresses with their keys. The setup adds your own.

Websites decide themselves which algorithms they show as verified. If yours does not know
post-quantum keys yet, sign with an Ed25519 key.
