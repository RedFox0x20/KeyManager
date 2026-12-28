# Runs the module in a virtual machine without a screen: the package, the
# agent as a user service, and a signature that git makes with it.
{ self, pkgs }:

pkgs.testers.runNixOSTest {
  name = "keymanager";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      programs.keymanager = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.keymanager-cli;
        agent = {
          enable = true;
          target = "default.target";
          sshAuthSock = true;
        };
        smartCards = true;
        defaultSettings.agent = {
          forget_after_minutes = 60;
          join = [ "/run/other.sock" ];
        };
      };
      programs.git.enable = true;
      # NixOS installs the completions for zsh only together with zsh.
      programs.zsh.enable = true;
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        # Starts the services of the user without a login.
        linger = true;
      };
    };

  testScript = ''
    def alice(command):
        # A login sets this variable, but su does not.
        runtime = "export XDG_RUNTIME_DIR=/run/user/1000"
        return machine.succeed(f"su -l alice -c '{runtime}; {command}'")

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("keymanager-agent.service", "alice")
    machine.wait_for_file("/run/user/1000/keymanager/agent.sock")

    with subtest("Manual pages and completions are installed"):
        machine.succeed("man --where keymanager-ssh-generate")
        machine.succeed("test -s /run/current-system/sw/share/zsh/site-functions/_keymanager")

    with subtest("Users start with the default settings and can change them"):
        assert "forget_after_minutes = 60" in alice("keymanager settings")
        alice("keymanager agent leave /run/other.sock")
        settings = alice("keymanager settings")
        assert "/run/other.sock" not in settings, settings
        assert "forget_after_minutes = 60" in settings, settings

    with subtest("The agent holds a key for SSH programs"):
        alice("keymanager ssh generate id_test --no-passphrase")
        alice("keymanager agent add id_test")
        assert "id_test" in alice("keymanager agent status")
        alice("SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/keymanager/agent.sock ssh-add -L | grep ssh-mldsa44-ed25519")

    with subtest("A login shell uses the agent"):
        sock = machine.succeed(
            "env -i XDG_RUNTIME_DIR=/run/user/1000 bash -lc 'echo $SSH_AUTH_SOCK'"
        )
        assert sock.strip() == "/run/user/1000/keymanager/agent.sock", sock

    with subtest("Git signs with the key"):
        alice("git config --global user.name Alice")
        alice("git config --global user.email alice@example.org")
        alice("keymanager git setup --ssh-key id_test --save")
        alice("keymanager git test")

    with subtest("Git signs with a certificate"):
        alice("keymanager cert authority create home --no-passphrase")
        alice("keymanager cert issue me --issuer home --for alice@example.org --usage email --no-passphrase")
        alice("keymanager git setup --certificate me --save")
        assert alice("git config --global gpg.format").strip() == "x509"
        assert alice("git config --global gpg.x509.program").strip() == "km-gpgsm"
        alice("keymanager git test")

    with subtest("Smart cards have their service"):
        machine.succeed("systemctl cat pcscd.socket")
  '';
}
