# Packages

There are no published packages yet. The files under `packaging/` build them.

| System | Command | Result |
|---|---|---|
| Nix | `nix build .` | `result/bin/keymanager` |
| Nix, server | `nix build .#keymanager-cli` | without the graphical interface |
| Nix, developers | `nix build .#keymanager-debug` | in debug mode, after running the tests of the program |
| Debian, Ubuntu | `packaging/linux/packages.sh deb` | `.deb` |
| Fedora, openSUSE | `packaging/linux/packages.sh rpm` | `.rpm` |
| Arch | `cd packaging/arch && makepkg` | `.pkg.tar.zst` |
| Other Linux | `packaging/linux/packages.sh appimage` | AppImage |
| Any Linux | `packaging/linux/packages.sh tarball cli` | archives, the second for servers |
| macOS | `packaging/macos/build.sh` | `.dmg` |
| Windows | `packaging\windows\build.ps1` | `.msi` and portable `.zip` |

The results are in `target/packages`. Build on the oldest system that you support. On Linux
you need the header files of PC/SC, for example `libpcsclite-dev`. Some formats need another tool: `cargo-deb`,
`cargo-generate-rpm`, `appimagetool`, or WiX 5 for the `.msi`.

`packaging/checksums.sh DIRECTORY` adds `SHA256SUMS` and, if `cargo-cyclonedx` is
installed, a list of all components (SBOM, in the format of CycloneDX).

On Windows, the start menu opens `keymanager-window.exe`, which starts `keymanager.exe`
without a console. Use `keymanager.exe` on the command line.

macOS and Windows have not been tested yet. Their programs are not signed by a known
publisher, so the system warns when you open them.

The crates have what crates.io asks for, but `publish = false` in the main `Cargo.toml` keeps
them from being uploaded by accident. After you change it to `true`, this checks them without
uploading anything:

    cargo package --workspace --exclude km-testkit --exclude keymanager-window

The program needs the libraries under `crates/` there too, all with the same version. When you
change the version, change it in every place in the main `Cargo.toml`. `km-testkit` and
`keymanager-window` are never published.

The packages for Linux contain the agent as a user service for systemd, and files for other
service managers in `/usr/share/keymanager/services`. See
[Start it when you log in](git-signing.md#start-it-when-you-log-in).

A portable copy keeps its data where you want: set `KEYMANAGER_HOME` to a folder.

## NixOS

```nix
{
  inputs.keymanager.url = "git+file:///path/to/this/repository";

  # in the configuration of the system:
  imports = [ inputs.keymanager.nixosModules.default ];
  programs.keymanager = {
    enable = true;
    agent.enable = true;       # starts the agent with the session
    agent.sshAuthSock = true;  # ssh and git use it
    agent.join = [ "%t/gnupg/S.gpg-agent.ssh" ];  # also offer the keys of GnuPG
    smartCards = true;         # OpenPGP cards
    defaultSettings.defaults.ssh = "ed25519";  # see "Default settings"
  };
}
```

## home-manager

```nix
{
  imports = [ inputs.keymanager.homeManagerModules.default ];
  programs.keymanager = {
    enable = true;
    agent.enable = true;
    agent.sshAuthSock = true;
    git = {
      enable = true;
      format = "ssh";
      key = "~/.ssh/id_mldsa44_ed25519.pub";
    };
    ssh.include = true;        # hosts from ~/.ssh/keymanager.conf
  };
}
```

## Default settings

The modules can provide settings, with the names from the
[settings file](customising.md#the-settings-file):

| Option | Modules | Effect |
|---|---|---|
| `programs.keymanager.defaultSettings` | NixOS, home-manager | used until the user changes a setting in the program |
| `programs.keymanager.settings` | home-manager | fixed; the program cannot save changes |

```nix
programs.keymanager.defaultSettings = {
  terminal = "foot";
  appearance.theme = "dark";
  agent.forget_after_minutes = 60;
};
```

Defaults from home-manager take precedence over those from NixOS. A settings file from an
older version of the program contains every setting, so it hides the defaults. Delete the
lines that you did not choose yourself.

The overlay `overlays.default` adds `keymanager` and `keymanager-cli` to your packages.
