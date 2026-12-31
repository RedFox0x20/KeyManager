# NixOS module: installs the program for all users, and optionally its agent.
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
  # The agent tells the sockets apart by their names. Those for GnuPG take the
  # place of its own, which must not listen at the same time.
  socket = name: path: conflicts: {
    description = "Socket of the agent of Key Manager (${name})";
    inherit conflicts;
    wantedBy = [ "sockets.target" ];
    socketConfig = {
      ListenStream = "%t/${path}";
      FileDescriptorName = name;
      Service = "keymanager-agent.service";
      SocketMode = "0600";
      DirectoryMode = "0700";
    };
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
        Values for the settings that a user has not changed. The program
        can still change every setting. `keymanager settings list` shows the names.
      '';
    };

    agent = {
      enable = lib.mkEnableOption "the agent that signs for git and SSH, for every user";

      target = lib.mkOption {
        type = lib.types.str;
        default = "graphical-session.target";
        example = "default.target";
        description = ''
          User unit that starts the agent. Without a graphical session, use
          `default.target`; keys that need approval are refused then.
        '';
      };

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
          session.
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

    smartCards = lib.mkEnableOption "the service that OpenPGP cards need";
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        environment.systemPackages = [ cfg.package ];
      }
      (lib.mkIf (cfg.defaultSettings != { }) {
        environment.etc."keymanager/defaults.toml".source =
          toml.generate "keymanager-defaults.toml" cfg.defaultSettings;
      })
      (lib.mkIf cfg.agent.enable {
        assertions = [
          {
            assertion = !(cfg.agent.gnupg && config.programs.gnupg.agent.enable);
            message = ''
              programs.keymanager.agent.gnupg and programs.gnupg.agent.enable both choose
              the agent of GnuPG. Turn one of them off.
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
        # Complete, because an addition to the unit of the package could not
        # take away that it stops together with the graphical session.
        systemd.user.services.keymanager-agent = {
          description = "Agent of Key Manager, which signs for git and SSH";
          partOf = [ cfg.agent.target ];
          wantedBy = lib.optional (!cfg.agent.socketActivation) cfg.agent.target;
          after = lib.optional (cfg.agent.target == "graphical-session.target") cfg.agent.target;
          # Keep the PATH of the user, as with the unit of the package.
          enableDefaultPath = false;
          serviceConfig = {
            ExecStart = "${lib.getExe cfg.package} agent run${lib.concatMapStrings (socket: " --join \"${socket}\"") cfg.agent.join}";
            Restart = "on-failure";
            # Unlocked keys must not get to the disk.
            MemorySwapMax = 0;
          };
        };
      })
      (lib.mkIf (cfg.agent.enable && cfg.agent.sshAuthSock) {
        assertions = [
          {
            assertion = !config.programs.ssh.startAgent;
            message = ''
              programs.keymanager.agent.sshAuthSock and programs.ssh.startAgent
              both choose the SSH agent. Turn one of them off.
            '';
          }
        ];
        # An agent that was forwarded through a connection stays in use.
        environment.extraInit = ''
          if [ -z "$SSH_AUTH_SOCK" ] && [ -n "$XDG_RUNTIME_DIR" ]; then
            export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/keymanager/agent.sock"
          fi
        '';
      })
      (lib.mkIf cfg.smartCards {
        services.pcscd.enable = true;
      })
    ]
  );
}
