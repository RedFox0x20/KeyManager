# Test on Linux

What to try on real Linux systems, besides the [test plan](test-plan.md) for all systems. Read
[Protect your own keys](test-plan.md#protect-your-own-keys) there first. Steps that begin with **Test
account:** change the installation, the login, or files of other programs. Do them only in a virtual
machine, or in a user account made for the test. Installing a package always changes the whole system,
so use a virtual machine for that.

The automatic tests cover the commands, and the NixOS module without a desktop. The workflow *Packages*,
which builds the packages and installs those for Debian and Arch, has not run yet. So all of
[Install](#install) is new ground.

## Install

Get the files from a [release](https://github.com/RedFox0x20/KeyManager/releases) or a run of the
workflow *Packages*, or [build them](packages.md). Before anything else,
[check the download](updates.md#check-a-download).

**Test account:** each table row is one test, in a fresh virtual machine with a desktop.

| System | Command |
|---|---|
| Debian, Ubuntu | `sudo apt install ./keymanager_*.deb` |
| Fedora | `sudo dnf install ./keymanager-*.rpm` |
| openSUSE | `sudo zypper install --allow-unsigned-rpm ./keymanager-*.rpm` |
| Arch | `sudo pacman -U keymanager-*.pkg.tar.zst` |

1. Run the command. It installs the package, and names no missing library.
2. `keymanager --version` prints the version.
3. `man keymanager-ssh-generate` shows the manual page. In a new terminal, `keymanager ss` and the Tab
   key complete the command.
4. *Key Manager* is in the application menu, with its icon. It opens the window.
5. The window, the task bar and the list of open windows show the same icon.
6. Do the rest of this section for the other kinds of packages, and then the
   [test plan](test-plan.md).
7. At the end, remove the package as [Remove the program](updates.md#remove-the-program) says. The
   menu entry is gone, and so are the files in `/usr/share/keymanager`.

### AppImage

1. `chmod +x keymanager-*.AppImage`, then start it with a double click. The window opens.
2. Start it in a terminal with `./keymanager-*.AppImage ssh list`. It prints the list.
3. **Test account:** make two links in a folder of your search path. The names count:

       mkdir -p ~/.local/bin
       ln -s "$(realpath keymanager-*.AppImage)" ~/.local/bin/keymanager
       ln -s "$(realpath keymanager-*.AppImage)" ~/.local/bin/km-gpg

   `keymanager --version` and `km-gpg --version` both answer.
4. Set up signing in git with an OpenPGP key, restart the computer, and make a commit. It is signed.
5. Start the agent with `keymanager agent start`, close the window and all terminals, and ask for a
   signature in a new one. The question appears.

### Archive

1. Unpack `keymanager-*-linux-*.tar.gz` in your home folder, and start `bin/keymanager` in it. The
   window opens.
2. Do the same on the oldest system that you have. It starts there too, or names the library that is
   missing. Write down which one.

### NixOS and home-manager

1. **Test account:** add the module for [NixOS](packages.md#nixos) with `agent.enable`,
   `agent.sshAuthSock` and `smartCards`, and rebuild the system. This succeeds.
2. Restart and log in to the desktop. `systemctl --user status keymanager-agent.service` says that it
   is running, and `echo $SSH_AUTH_SOCK` ends with `keymanager/agent.sock`, also in a terminal that you
   open from the menu.
3. Add a key and ask for a signature. The question appears in a window.
4. Do the same with the module for [home-manager](packages.md#home-manager), with `git.enable`. The
   page *Git signing* says that the configuration cannot be changed, and offers options to copy.

## Desktops

Do the sections *First start*, *Questions of the agent*, *Clipboard* and *Window* of the
[test plan](test-plan.md) on each desktop that you have. The most important are GNOME, KDE Plasma, and
one tiling window manager, such as Sway, Hyprland or i3.

`echo $XDG_SESSION_TYPE` tells whether the session is `wayland` or `x11`. If your desktop offers both
when you log in, do both. On a Wayland session, `env -u WAYLAND_DISPLAY keymanager` runs the window
through X11.

1. The script `scripts/test-prompts.sh` is in the source code. It opens all question windows with
   sample text, one after the other, and uses no keys. Type anything, or press a button, to come to the
   next. In the terminal, it prints `answered` or `refused or closed`.

   | Name | What you see |
   |---|---|
   | `approve` | *Allow the use of your SSH key?*, to sign for git. *Allow this time* |
   | `login` | the same for a login to `server.example.org`, asked by another computer. *Allow for 1 hour* |
   | `sha1` | the same with a warning about SHA-1 |
   | `passphrase` | *Unlock your OpenPGP key*, to open a message, with a field |
   | `card-pin` | *Unlock your card*, with 3 tries left |
   | `unlock` | *Unlock your SSH key*, and that the password before was wrong |
   | `unlock-card` | *Unlock your card*, with 1 try left |
   | `pin` | *Unlock your security key* |
   | `touch`, `touch-card` | *Touch your security key* and *Touch your card*, with the button *Close* |

   Each window is small, in the centre, and shows all of its text without a scroll bar.
   `scripts/test-prompts.sh login` opens only one.
2. In a tiling window manager, these windows float above the others, and are not stretched.
3. Open a question while another program fills the screen. Write down whether you see it.
4. Press *Connect* on the page *Hosts*, and again in the question for the user name. The terminal of your desktop opens. If the message says that no
   terminal was found, enter yours in *Settings* as *Terminal command*, and try again.
5. *Browse* opens the file dialog of your desktop. In a window manager without one, it opens none, and
   the window still works.
6. On X11, drop a file on the window. It asks what to do. On Wayland, the window cannot take dropped
   files, and the *Dashboard* does not offer it.
7. Select a part of a password that is shown after a backup, and press the middle mouse button in an
   editor. The password is not pasted.
8. Change the colour of the *Icon* in *Settings*. On X11, the task bar shows the new colour.

## The agent and service managers

**Test account:** all of this section, without the variables of the test plan. A service does not know
them.

### Systemd

1. `systemctl --user enable --now keymanager-agent.service`, and put
   `eval "$(keymanager agent env)"` into the start file of your shell. Restart the computer and log in.
   `keymanager agent status` answers.
2. Add a key and ask for a signature. The question appears in a window.
3. `keymanager agent status` has no warning about swap space, also on a computer whose swap is not
   encrypted.
4. Log out and log in again, without a restart. The agent answers, and holds no keys.
5. Log in to a second desktop, for example KDE after GNOME. The question appears there too.
6. Now use the socket: `systemctl --user disable --now keymanager-agent.service`, then `systemctl
   --user enable --now keymanager-agent.socket`. Restart and log in. `ssh-add -l` starts the agent,
   and the question of a key appears in a window.
7. On a computer without `graphical-session.target`, follow
   [the other way](git-signing.md#linux) with `default.target`. The agent runs after a restart.

### OpenRC, runit and dinit

For example Gentoo or Alpine with OpenRC 0.60 or later, Void with runit, and Chimera or Artix with
dinit.

1. Follow [the steps for your service manager](git-signing.md#linux). Every command works as written
   there.
2. Restart and log in. `keymanager agent status` answers.
3. Add a key and ask for a signature. The question appears in a window. If the agent says that it has
   no display, write down when the service was started.
4. Kill the agent with `pkill -f "keymanager agent run"`. The service manager starts it again.
5. Stop the service with the command of your service manager. It stays off.

### In place of ssh-agent and gpg-agent

1. Start with the usual agents of your desktop. `ssh-add -l` lists a key of them.
2. `keymanager agent join`, then `eval "$(keymanager agent start)"`. `ssh-add -l` lists the same key,
   and `keymanager agent status` names the other agent.
3. Create a key with GnuPG, `gpg --quick-generate-key "Gnu <gnu@example.org>"`, and one with
   `keymanager pgp generate "Test <test@example.org>" --algorithm gnupg-compatible`.
4. `keymanager agent gnupg setup` shows the changes. Repeat it with `--save`, and run the commands that
   it prints.
5. `keymanager agent status` says that `gpg` uses this agent.
6. Sign with both: `echo a | gpg --clearsign -u test@example.org` asks in a window of Key Manager, and
   `echo a | gpg --clearsign -u gnu@example.org` in the window of GnuPG.
7. Restart the computer and repeat step 6. If `gpg` started its own agent first, `keymanager agent
   status` says so.
8. Use a program that calls `gpg`, such as `pass` or a mail program. It opens a message with the key of
   Key Manager.
9. `keymanager agent gnupg undo`, and run the commands that it prints. Step 6 works for
   `gnu@example.org`, and Key Manager asks for nothing.
10. `keymanager agent leave SOCKET`, with the socket from step 2. Take the line out of the start file of
    your shell, and log in again. `ssh-add -l` shows the keys of your desktop.

### Text console and login from elsewhere

1. Press Ctrl+Alt+F3 and log in on the text console. `keymanager agent start` says that keys which need
   approval are refused, if no agent runs yet.
2. `keymanager agent terminal`, then ask for a signature. The question appears in this terminal.
3. Log in to this computer with `ssh` from another one, and do the same. The question appears in that
   terminal, and not on the desktop.

## Locked screen and sleep

Do [the common steps](test-plan.md#locked-screen-and-sleep) on each desktop. The agent learns of the
lock from the service logind of systemd or elogind.

1. Lock GNOME and KDE with the menu, and with Super+L. Both ways count.
2. `loginctl lock-session` counts too.
3. Start `swaylock`, `hyprlock` or `i3lock` directly. The agent does not notice that, and keeps the
   keys. This is [described](git-signing.md#when-it-forgets-keys).
4. Let the program that watches for idle time run `loginctl lock-session` instead. Now the agent
   forgets the keys.
5. `systemctl suspend`, and wake the computer. The keys are forgotten, also if the screen was not
   locked.
6. Close the lid of a laptop and open it after two minutes. The same.
7. `systemctl hibernate`, if your system can do that. The same.
8. While you are logged in, let another user log in and lock the screen there. Your keys stay ready.
9. On a system without logind, `keymanager agent status` says that the agent cannot notice the lock.

## Swap space

`swapon --show` lists the swap space.

1. On a computer whose swap partition is not encrypted, start the agent with `keymanager agent start`.
   `keymanager agent status` warns that unlocked keys can get to the swap space.
2. With encrypted swap, also on LVM, and with zram only, there is no warning.
3. A swap file on an encrypted disk still gives the warning, because the agent does not see that the
   disk below it is encrypted.
4. **Test account:** `keymanager agent stop`, then start it as a [service](#systemd). The warning is
   gone.

## The version for servers

Use a virtual machine without a desktop, and the archive `keymanager-cli-*-linux-*.tar.gz`.

1. Unpack it and run `bin/keymanager --help`. There is no command `gui`, and no library is missing.
2. Log in with `ssh`, and create a key: `bin/keymanager ssh generate id_server`. It asks for a
   password in the terminal.
3. **Test account:** follow the way with `default.target` for [systemd](#systemd), and let the agent
   run without a login with `loginctl enable-linger`. Restart. `keymanager agent status` answers right
   after you log in.
4. Add a key with `--approval always`. `ssh` to another server uses it without a question.
5. Add a key without that option. `keymanager agent status` says that it is refused, and names what to
   do.

## Results

Copy the table, and add a line for each run. *System* is the distribution with its version, the desktop,
and Wayland or X11. For the installation, name the kind of package. An empty table means that nobody has
tested this yet.

| Version | System | Date | Failed steps |
|---|---|---|---|
| | | | |
