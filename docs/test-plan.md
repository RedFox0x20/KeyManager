# Test plan

For people who try Key Manager by hand, on their own computer or in a virtual machine. You need no
knowledge of programming, but you will type commands into a terminal.

Automatic tests already compare the results with OpenSSH, GnuPG, git and OpenSSL. They have no
desktop, no installer, no clipboard, no screen that locks and no second computer. That is what these
pages are for:

| Page | What it covers |
|---|---|
| this page | everything that is the same on all systems |
| [Linux](test-linux.md), [macOS](test-macos.md), [Windows](test-windows.md) | installing, starting when you log in, and what is special there |
| [Test with real devices](hardware-test.md) | security keys, cards and tokens |

Begin with the page of your system, up to the end of its installation. Then do this page, and then
the rest of the other one. You do not have to do everything: each section stands for itself, once you
have [prepared](#prepare) and created the keys.

## Protect your own keys

**The best place is a virtual machine, or a user account of its own on your computer.** Then nothing
here can reach your keys, and you can do every step.

Some steps change an installation, the login, the start file of your shell, or files that other
programs use. They begin with **Test account:**. Do them only in such an account or virtual machine,
never in your own account.

You can do the other steps in your own account, if you keep the files apart:

| What | What keeps it apart |
|---|---|
| keys, settings and agent of Key Manager | the variable `KEYMANAGER_HOME` |
| the settings of git, `~/.gitconfig` | the variable `GIT_CONFIG_GLOBAL` |
| the keys of GnuPG, `~/.gnupg` | the variable `GNUPGHOME` |
| the servers that OpenSSH knows, `~/.ssh/known_hosts` | a line in the SSH configuration of the test, and `ssh -F` |

They count only in the terminal where you set them. **A window that you open from the application menu
uses your own keys**, so start it with `keymanager` in that terminal.

## Prepare

You need git, OpenSSH, and for some steps GnuPG. Have a server ready on which you may change
`~/.ssh/authorized_keys`, best a second virtual machine. The steps call it `SERVER`, and your account
there `me`.

1. Open a terminal and set the variables. Do this again in every new terminal, also in a test
   account, so that the paths below are right. On Linux and macOS:

       export KEYMANAGER_HOME="$HOME/km-test"
       export GIT_CONFIG_GLOBAL="$KEYMANAGER_HOME/config/gitconfig"
       export GNUPGHOME="$KEYMANAGER_HOME/gnupg"

   On Windows, in PowerShell:

       $env:KEYMANAGER_HOME = "$HOME\km-test"
       $env:GIT_CONFIG_GLOBAL = "$env:KEYMANAGER_HOME\config\gitconfig"
       $env:GNUPGHOME = "$env:KEYMANAGER_HOME\gnupg"

2. Create the folders. On Linux and macOS:

       mkdir -m 700 "$KEYMANAGER_HOME" "$KEYMANAGER_HOME/ssh" "$KEYMANAGER_HOME/config" "$GNUPGHOME"

   On Windows:

       mkdir $env:KEYMANAGER_HOME\ssh, $env:KEYMANAGER_HOME\config, $env:GNUPGHOME

3. Write these two lines into the new file `km-test/ssh/config`, with the full path of your home
   folder in place of `HOME`. On Windows, write the path with `/`:

       Host *
         UserKnownHostsFile "HOME/km-test/ssh/known_hosts"

4. `keymanager settings path` prints a file in `km-test`. If it does not, stop here: the variables
   are not set.
5. `keymanager health` lists the programs that it found, with their versions. Write them down for the
   results.
6. Go to the folder `km-test`, and create a file to work with:

       cd "$KEYMANAGER_HOME"                  # in PowerShell: cd $env:KEYMANAGER_HOME
       echo hello > note.txt

## First start

1. `keymanager` opens the window with the *Dashboard*. *First steps* lists what to do.
2. Click every section of the sidebar. Each opens at once, and none shows an error.
3. Make the window as small as possible, then as large as the screen. No text or button is cut off or
   out of reach.
4. If you have two screens with different scaling, move the window to the other one. The text is sharp
   there and has the usual size.
5. Close the window and start it again. It shows the page that was open before.
6. Switch your desktop between light and dark. The window follows, while *Theme* in *Settings* is
   *System*.

## SSH keys and a server

1. On the page *SSH keys*, choose *New key*. Name it `id_test`, type a password twice, and press
   *Create key*. The key appears in the list.
2. Choose *Import*, then *Browse*. The file dialog of your system opens. *Cancel* in it changes
   nothing.
3. Create a key with other software, `ssh-keygen -t ed25519 -f other -N ""`, and import it with
   *Browse*, as `id_other`. It is in the list, with the note *No password*.
4. On the page *Hosts*, choose *Add host*. Enter the address of the server, your user name there and
   the key `id_test`. As *Name in the configuration*, enter `testserver`. As *Direction*, choose
   the one that ends with `to testserver`, and press *Set up*. The
   window asks whether this is the right server. No terminal opens. On Windows, a small window asks
   instead. Press *Refuse*. The form is back, and `testserver` is not in the list. Press *Set up* again.
5. Compare the fingerprint with the one that `ssh-keygen -lf` shows on the server for its key in
   `/etc/ssh`. They are the same. Press *Trust this server*. Type a wrong password first: you are
   asked again. Then type the right one. The window says that the key can now log in, and
   `testserver` appears in the list.
6. Start the [agent](#questions-of-the-agent) and add the key, as in the first two steps there. Press
   *Test* for `testserver`. It says *Logging in works.*
7. Press *Connect*. The window asks for the user name, which is filled in. Press *Connect* there. A
   terminal opens, and you are logged in without the password of the server. Do it again with the
   password of the server: you are logged in, and the terminal does not ask for it.
8. `ssh -F ssh/config testserver` in your terminal logs in too. `testserver` is in
   `km-test/ssh/keymanager.conf`, and the first line of `km-test/ssh/config` includes this file.
9. Look into your own `~/.ssh/known_hosts`. The server is not in it.
10. **Test account:** turn on the SSH server of this computer, and choose *Both ways* for
    `testserver`. The form shows which lines both computers get. As *Address* of this
    computer, on the right, enter one that the server reaches. Leave the passwords empty, and press *Set up both
    ways*. Afterwards, `ssh` on the server, with the name from the form, logs in to this computer
    without a password. For this step, leave out the variables of
    [Prepare](#prepare), as the SSH server of the system does not know them.
    Do it once more with the direction from `testserver`, another file name and another algorithm.
    Nothing new is in the list of keys on the server.
11. Choose *Manage keys* for `testserver`. Your key and the one of the server are listed. Select the
    one of the server, leave *Also delete* off, and remove it. The server can no longer log in to this
    computer, and still has its key.

## OpenPGP keys

1. On the page *OpenPGP keys*, choose *New key*. Enter `Test` and `test@example.org`, choose the
   algorithms that are *GnuPG compatible*, type a password twice and create it. The key appears
   below *Your keys*.
2. Export the public key into a file in `km-test`:

       keymanager pgp export test@example.org --output test.asc

3. Import `test.asc` in another program that knows OpenPGP, such as a mail program. It shows the same
   name and fingerprint.
4. Encrypt a text for the key in that program, and open it on the page *Encrypt & decrypt*. The text
   is the same, also letters such as `ä` and `é`.
5. Sign a text on the page *Sign & verify*, and check it in the other program. It says that the
   signature is right.

## Signing in git

1. `git config --global user.name Test` and `git config --global user.email test@example.org` print
   nothing. Without a test account, look into your own `~/.gitconfig`: nothing changed there.
2. On the page *Git signing*, choose the key `id_test`. The window shows the changes. Press
   *Save to global configuration*.
3. Press *Make a test signature*. The window says *Git signed a test commit and accepts the
   signature.*
4. Make a commit with the programs that you usually work with, such as an editor. They must be started
   from the same terminal, or run in the test account:

       git init repository
       cd repository
       git commit --allow-empty -m Test

   A window asks for your approval or for the password.
5. `git log --show-signature -1` says `Good "git" signature for test@example.org`.
6. Choose *Stop signing*. The window shows what it removes. After *Remove settings*, a new commit has
   no signature.
7. Do steps 2 to 5 again with the OpenPGP key. This time, git says `Good signature from`.

## Encrypt, decrypt and certificates

1. On the page *Encrypt & decrypt*, tab *Encrypt*, choose *File*, then *Browse*, and pick `note.txt`. Choose the key
   of *Test*, and encrypt. The window names the new file.
2. Open the new file on the tab *Decrypt*. The result is the same as `note.txt`.
3. Create an authority and a certificate for this computer:

       keymanager cert authority generate testca --algorithm ecdsa-p384 --no-passphrase
       keymanager cert issue testweb --issuer testca --for localhost --algorithm ecdsa-p384 --no-passphrase

   Both are on the page *Certificates*.
4. Write both certificates into files, and open them with the program of your system for certificates.
   It shows the names `testca` and `localhost`:

       keymanager cert export testca --output testca.pem
       keymanager cert export testweb --output testweb.pem

5. **Test account:** let a browser trust `testca.pem`. Then start a small web server with
   `keymanager cert export testweb --secret --output testweb.key` and
   `openssl s_server -accept 8443 -www -cert testweb.pem -key testweb.key`. The browser opens
   `https://localhost:8443` without a warning. Remove the authority from the browser again.

## Questions of the agent

The agent asks in a small window. Each one must have the right size for its text, be in front of other
windows, and be usable without the mouse where it asks for a password.

1. Start the agent in a terminal on the desktop, and let SSH programs use it. On Linux and macOS,
   `eval "$(keymanager agent start)"`. On Windows:

       keymanager agent start
       keymanager agent env | Invoke-Expression

2. `keymanager agent add id_test` asks for the password. `keymanager agent status` says that the key
   *asks at the first use by each program*.
3. Ask for a signature:

       echo hello | ssh-keygen -Y sign -n file -f ssh/id_test.pub

   The window *Allow the use of your SSH key?* opens. It names the key, the fingerprint and
   `ssh-keygen`.
4. Press Enter, the space bar and some letters, without a click. Nothing happens, because the window
   can appear while you type.
5. Choose *Refuse*. The terminal shows an error and no signature.
6. Repeat step 3, and choose *Allow until the key is forgotten*. The terminal shows a signature.
7. Repeat step 3. It signs without a question.
8. Use `-n git` instead of `-n file`. It asks again, because this is another purpose.
9. `keymanager agent add id_test --approval ask`, then sign twice. It asks *Allow this time* both
   times.
10. Leave a question open for more than two minutes. It closes, and nothing is signed.
11. Press Ctrl+C in the terminal while a question is open. The window closes.
12. Ask for a signature in two terminals at the same time. The second question appears after you
    answered the first.
13. Make another program fill the screen, and start a signature with `sleep 10` before it. You notice
    the question.
14. Add the OpenPGP key: `keymanager agent add --pgp test@example.org`. Sign with
    `echo hello | km-gpg --batch --clearsign -u test@example.org`. The question says *Make a
    signature*.
15. Encrypt with `keymanager encrypt note.txt -r test@example.org`, and open the result with
    `keymanager decrypt note.txt.pgp --output opened.txt`. The question says *Open a message*.
16. Remove the key with `keymanager agent remove id_test`. Log in to `testserver` with *Connect*.
    OpenSSH itself asks for the password, in the terminal.
17. Add the key again, and log in with `ssh -A -F ssh/config testserver`. The question says *Log in
    to* and names the server. There, `ssh-add -L` lists the key, and the command of step 3, with a
    copy of `id_test.pub`, asks here. The question says that it comes from *another computer*.

## Locked screen and sleep

The pages for [Linux](test-linux.md#locked-screen-and-sleep),
[macOS](test-macos.md#locked-screen-and-sleep) and
[Windows](test-windows.md#locked-screen-and-sleep) say how to lock the screen there, and what else to
try.

1. Add `id_test` and the OpenPGP key to the agent, and sign once with each, as
   [above](#questions-of-the-agent). `keymanager agent status` does not say that a password is
   needed.
2. Lock the screen, wait 20 seconds, and unlock it.
3. `keymanager agent status` says for both keys *asks for the password at the next use*.
4. Sign with `id_test`. The window *Unlock your SSH key* opens, and the field for the password is
   ready.
5. Type a wrong password. The window opens again and says *That was not the right password.*
6. Type the right one and press Enter. The signature is made.
7. Do steps 2 to 6 with sleep instead of the lock. Let the computer sleep for more than two minutes.
8. Do steps 2 and 3 once more, but let the computer lock the screen by itself after a while.
9. Add the key `id_other`, which has no password, and lock the screen again. Afterwards, the agent asks
   whether the program may use it.
10. `keymanager settings set agent.forget_on_lock false`, then lock the screen. The keys stay ready.
    Turn it on again with `keymanager settings unset agent.forget_on_lock`.

## Clipboard

Copied secrets must disappear. Public keys may stay.

1. On the page *Backup*, choose *Create a random password* and *Create backup*. Press *Copy* below
   the password. A message says *Copied. It stays in the clipboard for one minute.* If it says
   something else, write that down.
2. Paste it into an editor. It is the password. Look into the history of the clipboard: on Windows
   with Win+V, on KDE with a click on the clipboard icon, on macOS and GNOME in the program that you
   use for that. The password is not there.
3. Wait for more than 60 seconds and paste again. Nothing appears.
4. Copy the password again. Within the minute, copy a word in another program. After two minutes,
   paste: the word is still there.
5. Copy the password again, close the window at once, and choose *Close anyway*. Paste: nothing
   appears.
6. Copy a public key on the page *SSH keys*. After two minutes, it is still there.
7. Copy a password in your password manager, and paste it into the password field of *New key*. Mark
   the field and press Ctrl+C: the clipboard stays as it was.
8. Mark a fingerprint on the page *SSH keys* and copy it. Paste it into another program.

## Window

### Dialogs

1. Choose *New key* on the page *SSH keys*. The cursor is in the first field. Fill in the fields and
   press Enter. The key is created.
2. Open the dialog again and press Escape. It closes, and nothing is created.
3. Choose *Delete* for that key, and type its name. Enter does nothing. Only a click on *Delete
   permanently* deletes it.
4. On the page *Backup*, choose *Choose a password* and type one. Open the page *Dashboard* and go
   back. The field is empty.

### Closing the window

1. On the page *Backup*, create a backup with a random password, and close the window. It asks *Close
   the window?* and says that the secrets of your new backup are still on the screen.
2. Choose *Back*. The page *Backup* still shows the password. Press *Done* there. Closing the window
   does not ask any more.
3. Create a large file of 4 GB: on Linux with `truncate -s 4G large`, on macOS with
   `mkfile -n 4g large`, on Windows with `fsutil file createnew large 4294967296`. Encrypt it with age
   on the page *Encrypt & decrypt*, and close the window while that runs. It says that something is
   still running.
4. Choose *Close anyway*. The window closes, and there is no file `large.age`. Write down if another
   new file is left. Delete the large file.

### Files

1. Give a file a name with spaces and other letters, such as `two words ä é.txt`. Encrypt it with
   *Browse*, and open the result. The names are right.
2. Not on Linux with Wayland: drop a file from your file manager onto the window. The window asks *What do you want to do?* and
   names the kind of file. Try a public key, a signature, a certificate and a text.
3. Drop several files at once. The window says that only the first one is used.
4. Open a dialog and drop a file. A message says to close the dialog first.

### Keyboard, screen reader and large text

1. Do not touch the mouse. Create an SSH key and delete it, only with Tab, Shift+Tab, Space, the arrow
   keys and Enter. A frame always shows where you are.
2. Press Ctrl+K, on macOS Command+K, type `backup` and press Enter. The page opens. F1 lists the
   shortcuts.
3. Type a password with letters such as `ä`, `é` and `ß` for a new key `id_letters`. In the terminal,
   `ssh-keygen -y -f ssh/id_letters` accepts the same password.
4. Turn on the screen reader: Orca on Linux, VoiceOver on macOS, Narrator on Windows. Create a key
   again. It reads the names of sections, fields and buttons, says no password, and reads the
   message at the end.
5. Let the agent ask a question while the screen reader is on. It reads the question.
6. In *Settings*, set *Text size* to the largest value. All pages and the questions of the agent still
   show all of their text.
7. Set the text size back, and set the scaling of your system to 200 %. The same holds.

### Activity and links

1. The page *Activity* has entries for what you did in the steps above, and for the commands that were
   started for it, such as `git commit`. *Discovery* also shows what was only looked up. No entry has a
   password.
2. Click *GitHub* and *MIT License* at the bottom of the window. Your browser opens both pages.

## Backup and a second computer

The second computer can be another virtual machine or test account.

1. On the page *Backup*, create a backup with *Split the password into shares* and *Make pages to
   print*. Open the file for printing in a browser and print as many pages as are needed to open the
   backup. Text and QR code are complete on each.
2. Scan the QR code of the page with a telephone that is offline. It shows the same text as the page.
3. Install Key Manager on the second computer, and copy the backup to it. There, do step 1 of
   [Prepare](#prepare), but do not create the folders or any key.
4. `keymanager backup test FILE --shares` asks for the shares. Type as many as are needed from the
   paper. It says that the backup is intact. With one share too few, it says how many are missing.
5. `keymanager backup restore FILE --in-place --all --shares` puts everything in its place.
6. `keymanager ssh list` and `keymanager pgp list` show the same keys as the first computer.
7. Look into `config` and `keymanager.conf` in `km-test/ssh`. They still have the paths of the first
   computer. If your home folder has another name here, correct them. Then `ssh -F "$KEYMANAGER_HOME/ssh/config" testserver` logs in,
   after it asked for the password of the key.
8. Encrypt a file for `test@example.org` on the first computer, and open it on the second one.
9. `keymanager keys health` lists no damaged files, and none that others can read. Warnings about keys
   without a password, and about classical keys, are right here.
10. **Test account:** follow [A new computer after a loss](loss.md#a-new-computer-after-a-loss) as it is
    written, without the variables. Each command works, and the keys are in their usual places.

Do steps 3 to 6 between two systems too, for example from Windows to macOS.

## Public servers

These steps contact servers on the internet, and tell them your address. They use no key of yours.

1. `keymanager tls check www.example.org` shows the certificates, and says that they are trusted.
2. `keymanager timestamp get note.txt --server http://timestamp.digicert.com` writes `note.txt.tsr`,
   and `keymanager timestamp verify note.txt.tsr` accepts it.
3. `keymanager contacts find --github USER`, with a user name of your choice, shows the keys of that
   person.
4. Only if you have a domain that leads to this computer: `keymanager cert acme issue site --for
   DOMAIN --agree-terms` gets a certificate from the test server of Let's Encrypt.
5. Only if you have a test account at GitHub or GitLab: add the public key `id_other` as a key for
   signatures there, and push a commit that is signed with it. The website shows the commit as
   verified.

## Update

**Test account:** all of this section. You need the version before this one. If there is none, write
that down and leave the section out. Leave out the variables of [Prepare](#prepare).

1. Install the old version, start its agent, and add a key with a password. Make a backup with it.
2. Leave the window open and the agent running. Install the new version over the old one, in the way
   that the page of your system says.
3. Ask for a signature with `echo hello | ssh-keygen -Y sign -n file -f ~/.ssh/id_test.pub`. The old
   agent still answers, and its question appears.
4. `keymanager agent stop`, then `keymanager agent start`. `keymanager --version` prints the new
   version.
5. Close the window and open it again. All keys, contacts and settings are there.
6. `keymanager backup test FILE` opens the backup of the old version.
7. Install the old version again. It opens its keys, or says that a file comes from a newer version. It
   does not change or empty that file.

## Remove the program

**Test account:** all of this section.

1. Follow [Remove the program](updates.md#remove-the-program) step by step. Each command works as
   written there.
2. Log out and log in again. No agent of Key Manager runs, and no message is about a missing program.
3. `ssh testserver`, `git commit` and `gpg --list-keys` work without Key Manager.
4. Compare what is left with the list there: the data, the settings, and the copies in
   `~/.ssh/backups` and `~/.ssh/retired`. Write down everything else that you find.
5. Install the program again. The keys and settings that were left are back.

## Clean up

1. `keymanager agent stop` ends the agent of the test.
2. Remove the public key of the test from `~/.ssh/authorized_keys` on the server.
3. Delete the folder `km-test`, and close the terminal.

## Results

Copy the table, and add a line for each run. *Version* is what `keymanager --version` prints, or the
commit. Name failed steps by their section, such as "Clipboard 3", and note what you saw instead. Write
down too what you left out. An empty table means that nobody has tested this yet.

| Version | System | Date | Failed steps |
|---|---|---|---|
| | | | |
