# Customising

Appearance, algorithms and the agent are in the section *Settings*. The sidebar and the dashboard
change where they are. Everything applies and is saved at once.

## Appearance

Light, dark or as the desktop; accent colour, colours of the icon, spacing, text size and
corners. The program warns you when the accent colour is hard to see, and suggests a similar one.

Save an appearance under a name to come back to it. *Export* writes it to a file that others
can import:

```toml
name = "Sea"

[appearance]
theme = "dark"          # system, light, dark
accent = [0, 140, 160]  # red, green, blue
icon = "green"          # blue, pink, green, amber, violet, light, gray
density = "compact"     # comfortable, compact
corner_radius = 4       # 0 to 20
font_size = 15.0        # 10 to 24
```

Values that are missing have their usual setting.
The window can also delete a saved theme, and asks first.

The colours of the icon apply inside the program and, on Windows and X11, to its window.
Application menus, and task bars on Wayland, take the icon from the menu entry instead. To change
it there on Linux, copy `keymanager.desktop` from the `applications` folder of the installation to
`~/.local/share/applications/` and replace `Icon=keymanager` in the copy with the name of another
icon, such as `Icon=keymanager-pink`.

## Sidebar and dashboard

Drag a section of the sidebar to move it within its group. A right click opens a menu with
*Move up*, *Move down* and *Hide*. With the keyboard, press `Shift+F10` or the menu key.
*Restore usual sidebar* undoes all changes.

A click on the title of a group folds it. It unfolds when you open one of its sections in another
way, such as with `Ctrl+K`.

Hidden sections are below *Hidden* at the end of the sidebar. They still open from there and
through `Ctrl+K`, and *Show* in their menu brings them back. The settings are always visible.

Each card of the dashboard has a button that hides it. *Show hidden cards* brings all of them back.

## Lists

Keys, hosts, contacts and certificates appear as a list or as cards. The list shows
everything about each entry. Cards show the most important facts and the actions. A click on a card
opens all details, and a right click copies its texts. Switch with the two
buttons next to the search. The choice applies to all of these sections.

## Shortcuts

| Keys | Action |
|---|---|
| `Ctrl+K` | search for a section or an action |
| `F1` or `?` | show the shortcuts |
| `Ctrl+PageDown`, `Ctrl+PageUp` | next and previous section |
| `Ctrl+1` to `Ctrl+8` | important sections |
| `Ctrl+N` | new SSH key |
| `Ctrl+,` | settings |
| `Shift+F10` | menu of a section in the sidebar |
| `Enter` | in a dialog: press its main button, unless that deletes something |
| `Escape` | close a dialog |

On macOS, use the command key instead of `Ctrl`.

Everything works without a mouse: `Tab` and `Shift+Tab` move between controls, `Space` uses
them, and a frame shows where you are. Controls have names for screen readers.

## The settings file

`keymanager settings path` prints where it is. An open window takes over what you change there,
or on the command line, when you come back to it:

```toml
terminal = "kitty"

[defaults]
ssh = "ed25519"            # or "auto", see below
certificate = "ecdsa-p256" # for new certificates and authorities

[activity]
enabled = true             # false: do not note what you and the program did
hidden = ["discovery"]     # types of entries that the window leaves out

[certificates]
trust_system = true        # false: only authorities that you chose

[agent]
forget_after_minutes = 60  # see "Signing in git"
forget_on_lock = true
join = []                  # sockets of other agents, whose keys are offered too

[sidebar]
order = ["ssh-keys", "hosts", "git-signing"]
hidden = ["hardware-keys"]
collapsed = ["care"]       # folded groups

[dashboard]
hidden = ["first-steps"]

[lists]
view = "grid"              # list, grid
```

On the command line:

    keymanager settings list                           # all settings in use
    keymanager settings get appearance.theme
    keymanager settings set appearance.theme dark
    keymanager settings set sidebar.hidden hardware-keys hosts   # a list
    keymanager settings unset appearance.theme         # the usual value again

If the file has a mistake, the program says so and does not overwrite it.

When you change a setting in the program, it writes only that one, and removes it from the file
if it is the default again. The rest of the text stays as you wrote it, with its order, empty
lines and entries that the program does not know. Comments always stay, also those above or
beside a setting that is removed.

### Algorithms of new keys

`ssh` and `pgp` below `[defaults]` are `"auto"` unless you change them: new keys are post-quantum
if the installed OpenSSH and GnuPG can use them, and otherwise classical. An algorithm from
`keymanager algorithms` always counts, whatever is installed.

### Defaults for others

Values for settings that the user has not changed can come from two more files of the same
format. The program never writes to them:

1. `/etc/keymanager/defaults.toml`, for all users, on Linux and macOS
2. `defaults.toml` next to the settings file, which takes precedence over the first

The buttons that restore settings go back to these values. The themes count as
one setting: once you change one, all of them come from your own file.

With Nix, set them [in the configuration](packages.md#default-settings).
