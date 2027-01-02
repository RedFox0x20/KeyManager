# home-manager module: the program, its agent, signing in git, and the hosts
# that the program keeps apart from a read-only SSH configuration.
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.keymanager;
  toml = pkgs.formats.toml { };
  # Where the program looks, which on macOS is not the XDG directory.
  configHome =
    if pkgs.stdenv.hostPlatform.isDarwin then
      "${config.home.homeDirectory}/Library/Application Support"
    else
      config.xdg.configHome;
  # The agent tells the sockets apart by their names. Those for GnuPG take the
  # place of its own, which other packages of the system may turn on.
  socket = name: path: conflicts: {
    Unit = {
      Description = "Socket of the agent of Key Manager (${name})";
    }
    // lib.optionalAttrs (conflicts != [ ]) { Conflicts = conflicts; };
    Socket = {
      ListenStream = "%t/${path}";
      FileDescriptorName = name;
      Service = "keymanager-agent.service";
      SocketMode = "0600";
      DirectoryMode = "0700";
    };
    Install.WantedBy = [ "sockets.target" ];
  };
in
{
  options.programs.keymanager = {
    enable = lib.mkEnableOption "Key Manager for SSH, OpenPGP and certificates";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.keymanager;
      defaultText = lib.literalExpression "keymanager.packages.\${system}.keymanager";
      description = "The package to use. `keymanager-cli` has no graphical interface.";
    };

    settings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example = lib.literalExpression ''{ defaults.ssh = "ed25519"; }'';
      description = ''
        Contents of the settings file. If this is not empty, the program cannot
        save changes to its settings; `defaultSettings` has no such effect.
        `keymanager settings list` shows the names.
      '';
    };

    defaultSettings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example = lib.literalExpression ''
        {
          defaults.ssh = "ed25519";
          agent.forget_after_minutes = 60;
        }
      '';
      description = ''
        Values for the settings that you have not changed in the program. The program
        can still change every setting. `keymanager settings list` shows the names.
      '';
    };

    agent = {
      enable = lib.mkEnableOption "the agent that signs for git and SSH (Linux only)";
      sshAuthSock = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether SSH programs use this agent instead of another one.";
      };

      socketActivation = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether the first program that needs the agent starts it, instead of the
          desktop.
        '';
      };

      gnupg = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether `gpg` uses this agent instead of its own. Run `keymanager agent
          gnupg setup` for the public halves of your keys.
        '';
      };

      join = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "%t/gnupg/S.gpg-agent.ssh" ];
        description = ''
          Sockets of other SSH agents whose keys this agent offers as well. `%t`
          stands for the runtime directory of the user.
        '';
      };
    };

    git = {
      enable = lib.mkEnableOption "signing of commits and tags with one of the keys";
      format = lib.mkOption {
        type = lib.types.enum [
          "ssh"
          "openpgp"
          "x509"
        ];
        default = "ssh";
        description = "Kind of the key.";
      };
      key = lib.mkOption {
        type = lib.types.str;
        example = "~/.ssh/id_mldsa44_ed25519.pub";
        description = "File of the public SSH key, or fingerprint of the OpenPGP key or certificate.";
      };
    };

    ssh.include = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether ssh also reads `~/.ssh/keymanager.conf`, where the program keeps
        the hosts that you add. Turn it on if home-manager creates `~/.ssh/config`,
        since the program cannot add the line then.
      '';
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        home.packages = [ cfg.package ];
      }
      (lib.mkIf (cfg.settings != { }) {
        home.file."${configHome}/keymanager/settings.toml".source =
          toml.generate "keymanager-settings.toml" cfg.settings;
      })
      (lib.mkIf (cfg.defaultSettings != { }) {
        home.file."${configHome}/keymanager/defaults.toml".source =
          toml.generate "keymanager-defaults.toml" cfg.defaultSettings;
      })
      (lib.mkIf cfg.agent.enable {
        assertions = [
          (lib.hm.assertions.assertPlatform "programs.keymanager.agent" pkgs lib.platforms.linux)
          {
            assertion = !(cfg.agent.gnupg && config.services.gpg-agent.enable);
            message = ''
              programs.keymanager.agent.gnupg and services.gpg-agent.enable both
              choose the agent of GnuPG. Turn one of them off.
            '';
          }
        ];
        systemd.user.sockets = lib.mkMerge [
          (lib.mkIf cfg.agent.socketActivation {
            keymanager-agent = socket "ssh" "keymanager/agent.sock" [ ];
          })
          (lib.mkIf cfg.agent.gnupg {
            keymanager-agent-gnupg = socket "gnupg" "gnupg/S.gpg-agent" [ "gpg-agent.socket" ];
            keymanager-agent-gnupg-extra = socket "gnupg-extra" "gnupg/S.gpg-agent.extra" [
              "gpg-agent-extra.socket"
            ];
          })
        ];
        systemd.user.services.keymanager-agent = {
          Unit = {
            Description = "Agent of Key Manager, which signs for git and SSH";
            PartOf = [ "graphical-session.target" ];
            After = [ "graphical-session.target" ];
          };
          Service = {
            ExecStart = "${lib.getExe cfg.package} agent run${lib.concatMapStrings (socket: " --join \"${socket}\"") cfg.agent.join}";
            Restart = "on-failure";
            # Unlocked keys must not get to the disk.
            MemorySwapMax = 0;
          };
          Install.WantedBy = lib.optional (!cfg.agent.socketActivation) "graphical-session.target";
        };
      })
      (lib.mkIf (cfg.agent.enable && cfg.agent.sshAuthSock) {
        # An agent that was forwarded through a connection stays in use.
        home.sessionVariablesExtra = ''
          if [ -z "$SSH_AUTH_SOCK" ] && [ -n "$XDG_RUNTIME_DIR" ]; then
            export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/keymanager/agent.sock"
          fi
        '';
      })
      (lib.mkIf cfg.git.enable {
        programs.git = {
          signing = {
            inherit (cfg.git) format key;
            signByDefault = true;
          }
          // lib.optionalAttrs (cfg.git.format != "ssh") {
            signer = "${cfg.package}/bin/${if cfg.git.format == "x509" then "km-gpgsm" else "km-gpg"}";
          };
          settings = lib.mkIf (cfg.git.format == "ssh") {
            gpg.ssh.allowedSignersFile = "~/.ssh/allowed_signers";
          };
        };
      })
      (lib.mkIf cfg.ssh.include {
        programs.ssh.includes = [ "~/.ssh/keymanager.conf" ];
      })
    ]
  );
}
