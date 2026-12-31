# Test on macOS

What to try on a Mac, besides the [test plan](test-plan.md) for all systems. Read
[Protect your own keys](test-plan.md#protect-your-own-keys) there first. Steps that begin with **Test
account:** change the installation, the login, or files of other programs. Do them only in a virtual
machine, or in a user account made for the test: *System Settings*, *Users & Groups*.

The automatic tests run many commands on a Mac with an Apple processor. They open no window, install
nothing, and never lock the screen. Do this page on a Mac with an Apple processor and on one with an
Intel processor, on macOS 11 or later.

## Install

1. Get the `.dmg` from a [release](https://github.com/RedFox0x20/KeyManager/releases) with a browser, so
   that macOS marks it as downloaded. [Check it](updates.md#check-a-download).
2. **Test account:** open it, and drag *Key Manager* onto *Applications*. It is copied without an error.
   All users of this Mac can see it there.
3. Open it from *Applications*. macOS warns that it cannot check the program, because Apple does not
   know who made it. This is expected. Choose *Done* or *Cancel*, not *Move to Bin*.
4. Allow it: on macOS 15 or later in *System Settings*, *Privacy & Security*, *Open Anyway*; on older
   versions with a right click on the program and *Open*. The window opens. Write down each message, if it
   was another one.
5. Close it and open it again. There is no warning any more.
6. The icon is right in the *Dock*, in *Applications*, and when you switch with Command+Tab.
7. *Get Info* on the program shows the version, and *Universal* as its kind. On a Mac with an Apple
   processor, the *Activity Monitor* shows *Apple* as its kind while it runs.
8. Make the command available in this terminal, then ask for the version:

       export PATH="/Applications/Key Manager.app/Contents/MacOS:$PATH"
       keymanager --version

   It prints the version, without another warning.
9. **Test account:** put the first of these lines into `~/.zshrc`. A new terminal knows the command.

Now do the [test plan](test-plan.md). On this system, also look at these points:

1. The shortcuts use Command instead of Ctrl, such as Command+K. Command+C, Command+V and Command+A work
   in every field, and Command+Q ends the program.
2. When you close the window with Command+Q while a new backup is shown, it asks first.
3. *Connect* on the page *Hosts* opens *Terminal*. The first time, macOS asks whether Key Manager may
   control it. After *Don't Allow*, the window goes on working.
4. *Browse* can open files in *Documents*, *Desktop* and *Downloads*. macOS asks once for each.
5. The question windows of the agent are in front of all others, also over a program that fills the
   screen. They are not at the place of the main window.
6. The source code has `scripts/test-prompts.sh`, which needs a variable here, since it looks for a
   desktop of Linux: `DISPLAY=:0 scripts/test-prompts.sh`. It shows
   [all question windows](test-linux.md#desktops) with sample text.

## The agent when you log in

**Test account:** all of this section, without the variables of the test plan. The agent that macOS
starts does not know them.

### Turn off the old one first

Before version 1.0, the file had another name. If both are there, two agents start.

1. `ls ~/Library/LaunchAgents` lists `io.keymanager.agent.plist` only if you used an earlier version. If
   it is not there, go on with the [new one](#turn-on-the-new-one).
2. Turn it off:

       launchctl bootout gui/$UID ~/Library/LaunchAgents/io.keymanager.agent.plist

3. Delete it with `rm ~/Library/LaunchAgents/io.keymanager.agent.plist`.
4. `launchctl list | grep keymanager` prints nothing, and `keymanager agent status` says that no agent
   is running. If one still answers, use `keymanager agent stop`.

### Turn on the new one

1. Copy the file and turn it on:

       mkdir -p ~/Library/LaunchAgents
       cp "/Applications/Key Manager.app/Contents/Resources/io.github.redfox0x20.keymanager.agent.plist" ~/Library/LaunchAgents/
       launchctl bootstrap gui/$UID ~/Library/LaunchAgents/io.github.redfox0x20.keymanager.agent.plist

2. `launchctl list | grep keymanager` shows `io.github.redfox0x20.keymanager.agent` once, and
   `keymanager agent status` answers.
3. Restart the Mac and log in. `keymanager agent status` answers, without a warning of macOS. *System
   Settings*, *General*, *Login Items* lists the agent.
4. Put `eval "$(keymanager agent env)"` into `~/.zshrc`, after the line with `PATH`, and open a new
   terminal. `ssh-add -l` answers for the agent of Key Manager.
5. Add a key and ask for a signature. The question appears in a window.
6. `keymanager agent stop`. The agent stays off until you log in again. This is what the file says.
7. Kill the agent with `pkill -9 -f "keymanager agent run"` after you started it again. macOS starts a
   new one within a few seconds.
8. Turn it off with `launchctl bootout` and the same arguments as in step 1, and delete the file.
   Restart. No agent runs.

## SSH, git and GnuPG

macOS has its own OpenSSH and git, and Homebrew has others. `ssh -V` and `git --version` tell which one a
terminal uses, and `which -a ssh git` lists all.

1. `/usr/bin/ssh -V` prints the version of macOS. With only that one, `keymanager health` says whether it
   knows post-quantum keys. A new key is of a kind that it can use.
2. Do [Questions of the agent](test-plan.md#questions-of-the-agent) with `/usr/bin/ssh-keygen` and
   `/usr/bin/ssh`.
3. **Test account:** `brew install openssh git gnupg`. `keymanager health` shows the new versions in a
   new terminal.
4. Do the same steps with the programs of Homebrew. The same agent answers both.
5. Open the window from *Applications* instead of the terminal. The *Dashboard* shows which programs it
   finds. Programs started this way do not know the search path of your shell, so write down if it finds
   other ones than `keymanager health`.
6. Make a signed commit with `/usr/bin/git` and with that of Homebrew, and with a program that has a
   window, such as an editor. All three are signed.
7. **Test account:** `keymanager agent gnupg setup --save`, and run the commands that it prints. The part
   for systemd does not exist here: use only `gpgconf --kill gpg-agent`, then start the agent of Key
   Manager again. `keymanager agent status` says that `gpg` uses it.
8. `echo a | gpg --clearsign -u test@example.org` asks in a window of Key Manager.
9. `keymanager agent gnupg undo`, and start the agent again. `gpg` uses its own agent.

## Disk that ignores capital letters

The disk of most Macs takes `Name` and `name` for the same file. `diskutil info /` shows the *File System
Personality*. Only *Case-sensitive* in it means that they differ.

1. `keymanager ssh generate id_case --no-passphrase`, then `keymanager ssh generate ID_CASE
   --no-passphrase`. The second one is refused, and `keymanager ssh export id_case` prints the same as
   before.
2. Create an age key `laptop` and then `Laptop`, on the page *Files & releases*. The second one is
   refused, or both are in the list and work.
3. Unpack a folder from Linux that has the files `a.txt` and `A.txt`, encrypted with `keymanager age
   encrypt`. The program says that a file is in the way. It does not lose one without a word.
4. Restore a backup from Linux with the keys `id_two` and `ID_TWO`. The same holds.
5. Encrypt a file whose name has the letter `é`, open it on Linux, and the other way round. The name
   looks the same on both.

## Locked screen and sleep

The agent looks at the screen every 10 seconds, so wait for at least 20 after you locked it. Do
[the common steps](test-plan.md#locked-screen-and-sleep), and these:

1. Lock with Control+Command+Q. The keys are forgotten.
2. Lock with the Apple menu, *Lock Screen*, and with a hot corner. The same.
3. Let the screen saver start and ask for the password. The same. If your settings ask for it only after
   some time, the keys stay until then.
4. Turn only the display off for a minute, without a password afterwards. The keys may stay.
5. `pmset sleepnow`, and wake the Mac after two minutes. The keys are forgotten.
6. Close the lid of a MacBook for two minutes. The same.
7. Unlock with Touch ID or with an Apple Watch. The keys stay forgotten, and the agent asks for the
   passphrase.
8. Switch to another user with the menu for fast user switching, wait 20 seconds and come back. Write down
   whether the keys were forgotten.
9. Do step 1 with the agent that [starts when you log in](#the-agent-when-you-log-in), and with one that
   you started in a terminal. Both notice it.
10. Leave the Mac for an hour with a key in the agent. In the *Activity Monitor*, the agent uses hardly any
    energy.

## Update and remove

**Test account:** all of this section.

1. For [Update](test-plan.md#update), drag the new version onto *Applications* and choose *Replace*, while
   the old agent runs. This works, or macOS says that the program is in use. Write down which.
2. For [Remove the program](test-plan.md#remove-the-program), move the application to the bin. What is left
   is in `~/Library/Application Support/keymanager`, `~/.ssh`, and `~/Library/LaunchAgents` if you did not
   delete the file there.

## Results

Copy the table, and add a line for each run. *System* is the version of macOS, the model of the Mac, and
Apple or Intel. An empty table means that nobody has tested this yet.

| Version | System | Date | Failed steps |
|---|---|---|---|
| | | | |
