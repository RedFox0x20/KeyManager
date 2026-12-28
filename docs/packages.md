# Packages

There are no published packages yet. The files under `packaging/` build them.

| System | Command | Result |
|---|---|---|
| Nix | `nix build .` | `result/bin/keymanager` |
| Nix, server | `nix build .#keymanager-cli` | without the graphical interface |
| Debian, Ubuntu | `packaging/linux/packages.sh deb` | `.deb` |
| Fedora, openSUSE | `packaging/linux/packages.sh rpm` | `.rpm` |
| Arch | `cd packaging/arch && makepkg` | `.pkg.tar.zst` |
| Other Linux | `packaging/linux/packages.sh appimage` | AppImage |
| Any Linux | `packaging/linux/packages.sh tarball cli` | archives, the second for servers |
| macOS | `packaging/macos/build.sh` | `.dmg` |
| Windows | `packaging\windows\build.ps1` | `.msi` and portable `.zip` |

The results are in `target/packages`. Build on the oldest system that you support. On Linux
you need the header files of PC/SC, for example `libpcsclite-dev`.

`packaging/checksums.sh DIRECTORY` adds `SHA256SUMS` and a list of all components
(SBOM, in the format of CycloneDX).

On Windows, the start menu opens `keymanager-window.exe`, which starts `keymanager.exe`
without a console. Use `keymanager.exe` on the command line.

macOS and Windows have not been tested yet. Their programs are not signed by a known
publisher, so the system warns when you open them.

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

With `programs.keymanager.settings` you can also set the settings themselves. The program
cannot change them then.

The overlay `overlays.default` adds `keymanager` and `keymanager-cli` to your packages.
