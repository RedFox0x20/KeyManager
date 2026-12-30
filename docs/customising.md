# Customising

All of this is in the section *Settings*. Changes apply and are saved at once.

## Appearance

Light, dark or as the desktop; accent colour, colours of the icon, spacing, text size and
corners. The program tells you when the accent colour is hard to see, and suggests a similar one.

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

The colours of the icon apply inside the program and, on Windows and X11, to its window.
Application menus, and task bars on Wayland, take the icon from the menu entry instead. To change
it there on Linux, copy `keymanager.desktop` from the `applications` folder of the installation to
`~/.local/share/applications/` and replace `Icon=keymanager` in the copy with the name of another
icon, such as `Icon=keymanager-pink`.

## Sidebar and dashboard

Hide sections that you do not need, and move the others within their group. A hidden section
still opens through `Ctrl+K`. The settings themselves are always visible.

## Shortcuts

Choose a shortcut in the list, then press the new keys. `Escape` cancels. A shortcut needs
`Ctrl`, `Alt` or a function key. The list shows when two actions share one.

The usual ones:

| Keys | Action |
|---|---|
| `Ctrl+K` | search for a section or an action |
| `F1` or `?` | show the shortcuts |
| `Ctrl+PageDown`, `Ctrl+PageUp` | next and previous section |
| `Ctrl+1` to `Ctrl+8` | important sections |
| `Ctrl+N` | new SSH key |
| `Ctrl+,` | settings |

On macOS, use the command key instead of `Ctrl`.

Everything works without a mouse: `Tab` and `Shift+Tab` move between controls, `Space` uses
them, and a frame shows where you are. Controls have names for screen readers.

## The settings file

`keymanager settings --path` prints where it is. An open window takes over what you change there,
or on the command line, when you come back to it:

```toml
terminal = "kitty"

[defaults]
ssh = "ed25519"            # or "auto", see below

[certificates]
trust_system = true        # false: only authorities that you chose

[agent]
forget_after_minutes = 60  # see "Signing in git"
forget_on_lock = true

[sidebar]
order = ["ssh-keys", "hosts", "git-signing"]
hidden = ["hardware-keys"]

[dashboard]
hidden = ["first-steps"]

[shortcuts]
sign = "Ctrl+Shift+S"
help = ""                # no shortcut
```

`keymanager settings` prints all settings in use. If the file has a mistake, the program says
so and does not overwrite it.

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

The buttons that restore settings go back to these values. The lists of shortcuts and themes
each count as one setting: once you change a shortcut, all of them come from your own file.

With Nix, set them [in the configuration](packages.md#default-settings).
