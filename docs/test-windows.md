# Test on Windows

What to try on Windows, besides the [test plan](test-plan.md) for all systems. Read
[Protect your own keys](test-plan.md#protect-your-own-keys) there first. Steps that begin with **Test
account:** change the installation, the login, or files of other programs. Do them only in a virtual
machine, or in a user account made for the test: *Settings*, *Accounts*, *Other users*.

Until now, Windows only had automatic tests and virtual machines. So results from a real computer help
most. Do this page on Windows 10 and on Windows 11. All commands are for PowerShell.

## Install

1. Get the `.msi` from a [release](https://github.com/RedFox0x20/KeyManager/releases) with a browser, so
   that Windows marks it as downloaded. [Check it](updates.md#check-a-download).
2. **Test account:** open it. SmartScreen warns about an unknown publisher. This is expected. Choose *More
   info*, then *Run anyway*. Write down each message, if it was another one.
3. The installation needs no password of an administrator, and ends without an error.
4. Open a new terminal: `keymanager --version` prints the version, and `Get-Command keymanager, km-gpg`
   shows both in `AppData\Local\Programs\Key Manager`.
5. *Key Manager* is in the start menu, with its icon. It opens the window, and no console appears behind it,
   not even for a moment.
6. The task bar shows the right icon. Pin the window there, close it, and open it from there.
7. *Settings*, *Apps* lists *Key Manager* with its version and icon.
8. Look at the search path of your user with `[Environment]::GetEnvironmentVariable("Path", "User")`. The
   folder is there once, and everything that was there before is still there.
9. Turn on *Smart App Control* or the virus scanner that you use, and start the program again. Write down
   if it is blocked.

Now do the [test plan](test-plan.md). On this system, also look at these points:

1. *Connect* on the page *Hosts* asks for the user name and then opens a console, in which you can type.
2. While the window works, for example during a health check, no console flashes up.
3. A password with `ä`, `é` and `ß`, typed in the window, is accepted in the console, and the other way
   round.
4. The question windows of the agent are in front of all others. If one stays behind, its button in the task
   bar blinks.

### Portable archive

1. Unpack the `.zip` into a folder whose name has spaces and other letters, such as `Portable Schlüssel`.
2. Set `KEYMANAGER_HOME` to a folder beside it, and start `keymanager-window.exe` with a double click and
   `keymanager.exe` from the terminal. SmartScreen may warn once. The window opens both times. The variable
   counts only for the terminal.
3. Move the folder to a USB drive, and do step 2 again.
4. `keymanager agent start` with `KEYMANAGER_HOME` starts an agent of its own, next to the usual one.

## The agent when you log in

**Test account:** all of this section, without the variables of the test plan.

1. Press Win+R and enter `shell:startup`. A folder opens. Put a shortcut to `start-agent.vbs` into it. That
   file is in `AppData\Local\Programs\Key Manager`.
2. Restart and log in. `keymanager agent status` answers in a new terminal. No console was visible.
3. Add a key and ask for a signature. The question appears in a window.
4. If Windows says that VBScript is missing or turned off, write down the version of Windows.
5. `keymanager agent stop`, then `keymanager agent start` in a terminal. Close the terminal.
   `keymanager agent status` still answers in a new one.
6. Delete the shortcut and restart. No agent runs.

## OpenSSH and Git for Windows

Windows has its own OpenSSH, and Git for Windows brings another one. Only that of Windows can talk to the
agent. `Get-Command ssh -All` lists both.

1. Start the agent, and let programs in this terminal use it:

       keymanager agent start
       keymanager agent env | Invoke-Expression

   `$env:SSH_AUTH_SOCK` now names a pipe that ends with a number, since `KEYMANAGER_HOME` is set. An
   agent for your own files, without that variable, has another name.
2. `C:\Windows\System32\OpenSSH\ssh-add.exe -L` lists the keys of the agent.
3. Do [Questions of the agent](test-plan.md#questions-of-the-agent) with `ssh-keygen.exe` and `ssh.exe` from
   the same folder.
4. Close the terminal and open a new one, without the variable. `ssh-add -L` asks the service of Windows
   instead, or says that no agent runs.
5. **Test account:** set the variable for all programs with `setx SSH_AUTH_SOCK
   "\\.\pipe\keymanager-agent-$env:USERNAME"`, then log in again. An editor and other programs use the agent
   too. Remove it at the end with `reg delete HKCU\Environment /v SSH_AUTH_SOCK /f`.
6. `keymanager git setup --ssh-key id_test --save`, then make a commit with Git for Windows. It asks for the
   password in the terminal, because the `ssh-keygen` of Git does not know the agent.
7. Let git use OpenSSH of Windows, and make another commit:

       git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe
       git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe

   The question of the agent appears in a window. `keymanager git setup --ssh-key id_test` leaves these
   lines as they are.
8. `git push` to a server that knows `id_test` works, and asks for the approval.
9. Set up git with an OpenPGP key. A commit asks for the password in a window, and the next one asks for
   nothing.
10. Do step 7 in *Git Bash* too, and in a program with a window, such as an editor.

### Administrator and other users

The name of the pipe contains the name of the user. Nobody else may use it.

1. Start the agent in an ordinary terminal. Open a second terminal with *Run as administrator*, as the same
   user, and run `keymanager agent status` there. It answers.
2. `keymanager agent stop`. Now start the agent in the terminal of the administrator. `keymanager agent
   status` in the ordinary one answers, or says that access is denied. It does not hang. Write down which.
3. **Test account:** log in as a second user at the same time, with *Switch user*. That user gives
   `keymanager agent status` and gets no keys of the first user.
4. As the second user, try the pipe of the first one, with their name in place of `FIRST`:

       $env:SSH_AUTH_SOCK = "\\.\pipe\keymanager-agent-FIRST"
       C:\Windows\System32\OpenSSH\ssh-add.exe -L

   It lists no keys.
5. Both users start their own agents, and each sees only their own keys.
6. Do step 1 with a user name that has a space or another letter, such as `Jörg Test`.

## Private files

1. `icacls $env:KEYMANAGER_HOME\ssh\id_test` lists only your own user. There is no line for *Users* or
   *Everyone*.
2. `C:\Windows\System32\OpenSSH\ssh-keygen.exe -y -f $env:KEYMANAGER_HOME\ssh\id_test` reads the key,
   without a warning about permissions.
3. Allow everybody to read the file: `icacls $env:KEYMANAGER_HOME\ssh\id_test /grant "*S-1-1-0:R"`. Write
   down whether `keymanager keys health` reports it. `ssh` refuses the key.
4. Restore a [backup](test-plan.md#backup-and-a-second-computer) with private keys. `icacls` shows only your
   own user for them too.

## Paths and names

1. **Test account:** use a user whose name has a space and another letter, such as `Jörg Test`. Install the
   program there, and do the sections *SSH keys and a server* and *Signing in git* of the
   [test plan](test-plan.md).
2. Encrypt and open a file in a folder whose path is longer than 260 characters. It works, or the message
   names the problem.
3. Encrypt a file on a network drive, such as `\\server\share\file.txt`, and in a folder of OneDrive.
4. Unpack an age folder from Linux with a file named `aux.txt`, and one named `a:b.txt`. The program says
   which file it cannot write, and does not write it elsewhere.

## Locked screen and sleep

The agent looks at the screen every 10 seconds, so wait for at least 20 after you locked it. Do
[the common steps](test-plan.md#locked-screen-and-sleep), and these:

1. Lock with Win+L. The keys are forgotten.
2. Let Windows lock the screen by itself, or with the screen saver and *On resume, display logon screen*. The
   same.
3. Choose *Sleep* in the start menu, and wake the computer after two minutes. The same.
4. Close the lid of a laptop for two minutes. The same.
5. Choose *Hibernate*, if Windows offers it. The same.
6. Unlock with a PIN, a fingerprint or the camera. The keys stay forgotten, and the agent asks for the
   password.
7. Lock and unlock within five seconds. The agent can miss that, so the keys may stay.
8. Open a question for the administrator, for example with *Run as administrator*, and wait 20 seconds before
   you answer. The keys stay. If they are forgotten, write that down.
9. Connect from another computer with Remote Desktop, and end the connection. Write down whether the keys were
   forgotten.
10. **Test account:** lock the screen while a second user works. The keys of the second user stay.
11. Leave the computer for an hour with a key in the agent. In the task manager, the agent uses hardly any
    processor time.

## Gpg4win

The agent does not stand in for that of GnuPG on Windows, so both work side by side.

1. **Test account:** install [Gpg4win](https://www.gpg4win.org). `keymanager health` shows its version.
2. Create a key in Kleopatra. The page *OpenPGP keys* offers it with the button that copies a key from GnuPG.
   Copy it with its secret key. Sign with it.
3. Copy a key from Key Manager to GnuPG. Kleopatra shows it, with the same fingerprint.
4. Encrypt a file in Kleopatra and open it in Key Manager, and the other way round.
5. `git config --global gpg.program` still names `km-gpg` after `keymanager git setup`. A commit with a key
   that only Gpg4win has is signed too, and Gpg4win asks for the password.

## Update and remove

**Test account:** all of this section.

1. For [Update](test-plan.md#update), open the new `.msi` while the agent and the window run. The installer
   asks to close them, or to restart the computer. Write down which. Afterwards, `keymanager --version` prints
   the new version, and *Settings*, *Apps* lists the program once.
2. Open the `.msi` of the older version. It says *A newer version is installed already.*
3. For [Remove the program](test-plan.md#remove-the-program), use *Settings*, *Apps*, *Key Manager*. The folder
   `AppData\Local\Programs\Key Manager`, the entry in the start menu and the entry in the search path are gone.
4. What is left is in `%APPDATA%\keymanager` and in the folder `.ssh`.

## Results

Copy the table, and add a line for each run. *System* is the version of Windows, as `winver` shows it, and
whether it was a real computer or a virtual machine. An empty table means that nobody has tested this yet.

| Version | System | Date | Failed steps |
|---|---|---|---|
| | | | |
