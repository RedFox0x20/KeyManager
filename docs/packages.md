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
`cargo-generate-rpm`, `appimagetool`, or WiX 5 for the `.msi`. The Nix flake has no packages for Macs
with an Intel processor, but `packaging/macos/build.sh` works there.

`packaging/checksums.sh DIRECTORY` adds `SHA256SUMS` and, if `cargo-cyclonedx` is
installed, a list of all components (SBOM, in the format of CycloneDX).

On Windows, the start menu opens `keymanager-window.exe`, which starts `keymanager.exe`
without a console. Use `keymanager.exe` on the command line.

On macOS, the command is inside the application. This line in `~/.zshrc` makes the terminal find it:

    export PATH="/Applications/Key Manager.app/Contents/MacOS:$PATH"

The programs for macOS and Windows are not signed by a known publisher, so the system warns when
you open them. [What was tested](security.md#what-was-tested) says how far each system was tried.

The crates have what crates.io asks for, but `publish = false` in the main `Cargo.toml` keeps
them from being uploaded by accident. After you change it to `true`, this checks them without
uploading anything:

    cargo package --workspace --exclude km-testkit --exclude keymanager-window

The program needs the libraries under `crates/` there too, all with the same version. `km-testkit` and
`keymanager-window` are never published.

The packages for Linux contain the agent as a user service for systemd, and files for other
service managers in `/usr/share/keymanager/services`. See
[Start it when you log in](git-signing.md#start-it-when-you-log-in).

A portable copy keeps its data where you want: set `KEYMANAGER_HOME` to a folder.

Every package contains the licences of the libraries and fonts that it uses, in
`THIRD-PARTY-LICENSES.txt`.

## Make a release

For the people who work on the project. Run the scripts inside of `nix develop`:

| Script | What it does |
|---|---|
| `scripts/audit.sh` | looks for known weaknesses in the libraries |
| `scripts/licenses.sh` | writes the list of licences again, after libraries changed. `--check` only compares |
| `scripts/set-version.sh VERSION` | changes the version everywhere. `release.sh` calls it |
| `scripts/release.sh VERSION` | runs all checks and tests, then makes the commit and the signed tag. It pushes nothing |
| `scripts/sign-release.sh VERSION --key NAME` | checks the files of the draft, signs their list and adds the signature |

1. Write the changes under "Unreleased" in `CHANGELOG.md`, and commit them on `master`.
2. Run `scripts/release.sh VERSION`, and push with the command that it shows.
3. GitHub builds the packages and puts them into a **draft**, which only the project sees.
4. Run `scripts/sign-release.sh`, look at the draft, and publish it by hand.

[Check a download](updates.md#check-a-download) is the other side of this.

## NixOS

```nix
{
  inputs.keymanager.url = "github:RedFox0x20/KeyManager";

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

On a server, nobody starts a graphical session, which the agent waits for. Let it start with your
login instead:

```nix
programs.keymanager.agent.target = "default.target";
```

Keys that need approval are refused there, so add them with `--approval always`. The module for
home-manager does not have this option.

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
