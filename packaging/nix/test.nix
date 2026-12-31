# Runs the module in virtual machines without a screen: the package, the agent
# as a user service, and a signature that git makes with it. On the second one,
# the agent takes the place of those of OpenSSH and GnuPG.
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

  nodes.replacement =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      programs.keymanager = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.keymanager-cli;
        agent = {
          enable = true;
          target = "default.target";
          socketActivation = true;
          sshAuthSock = true;
          gnupg = true;
        };
      };
      programs.git.enable = true;
      services.openssh.enable = true;
      environment.systemPackages = [
        pkgs.gnupg
        pkgs.pass
      ];
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
      };
    };

  testScript = ''
    def alice(command, on=machine):
        # A login sets this variable, but su does not.
        runtime = "export XDG_RUNTIME_DIR=/run/user/1000"
        return on.succeed(f"su -l alice -c '{runtime}; {command}'")

    start_all()
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("keymanager-agent.service", "alice")
    machine.wait_for_file("/run/user/1000/keymanager/agent.sock")

    with subtest("Manual pages and completions are installed"):
        machine.succeed("man --where keymanager-ssh-generate")
        machine.succeed("test -s /run/current-system/sw/share/zsh/site-functions/_keymanager")

    with subtest("Users start with the default settings and can change them"):
        assert "forget_after_minutes = 60" in alice("keymanager settings list")
        alice("keymanager agent leave /run/other.sock")
        settings = alice("keymanager settings list")
        assert "/run/other.sock" not in settings, settings
        assert "forget_after_minutes = 60" in settings, settings

    with subtest("The agent holds a key for SSH programs"):
        alice("keymanager ssh generate id_test --no-passphrase")
        alice("keymanager agent add id_test --approval always")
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
        alice("keymanager cert authority generate home --no-passphrase")
        alice("keymanager cert issue me --issuer home --for alice@example.org --usage email --no-passphrase")
        alice("keymanager git setup --certificate me --save")
        assert alice("git config --global gpg.format").strip() == "x509"
        assert alice("git config --global gpg.x509.program").strip() == "km-gpgsm"
        alice("keymanager git test")

    with subtest("Unlocked keys stay out of the swap space"):
        machine.succeed("dd if=/dev/zero of=/swap bs=1M count=16 && chmod 600 /swap && mkswap /swap && swapon /swap")
        assert "swap space" not in alice("keymanager agent status")
        # Without a service manager, the usual limit is too low to lock memory.
        open_home = "KEYMANAGER_HOME=/home/alice/open"
        alice(f"{open_home} keymanager agent start")
        assert "swap space" in alice(f"{open_home} keymanager agent status")
        alice(f"{open_home} keymanager agent stop")
        locked_home = "KEYMANAGER_HOME=/home/alice/locked"
        user = "setpriv --reuid alice --regid users --init-groups env HOME=/home/alice"
        machine.succeed(f"prlimit --memlock=unlimited:unlimited {user} {locked_home} keymanager agent start")
        assert "swap space" not in alice(f"{locked_home} keymanager agent status")
        machine.succeed("grep -h VmLck /proc/$(pgrep -n -u alice -f \"agent run --detached\")/status | grep -v \" 0 kB\"")
        # Checking a passphrase needs much memory at once.
        alice("echo secret > pw")
        alice(f"{locked_home} keymanager pgp generate Alice --passphrase-file pw")
        alice(f"{locked_home} keymanager agent add --pgp Alice --approval always --passphrase-file pw")
        assert "Alice" in alice(f"{locked_home} keymanager agent status")
        alice(f"{locked_home} keymanager agent stop")

    with subtest("Smart cards have their service"):
        machine.succeed("systemctl cat pcscd.socket")

    def bob(command):
        socket = "export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/keymanager/agent.sock"
        return alice(f"{socket}; {command}", on=replacement)

    replacement.wait_for_unit("sshd.service")
    replacement.wait_for_unit("keymanager-agent.socket", "alice")
    replacement.wait_for_unit("keymanager-agent-gnupg.socket", "alice")

    with subtest("The first connection starts the agent"):
        replacement.fail("pgrep -u alice -f \"agent run\"")
        assert "holds no keys" in bob("keymanager agent status")
        replacement.succeed("pgrep -u alice -f \"agent run\"")

    with subtest("An OpenPGP key and an SSH key are ready"):
        bob("echo secret > pw")
        bob("keymanager pgp generate Alice --algorithm gnupg-compatible --passphrase-file pw")
        bob("keymanager pgp add-login Alice --passphrase-file pw")
        bob("keymanager ssh generate id_test --passphrase-file pw")
        bob("keymanager agent add --pgp Alice --approval always --passphrase-file pw")
        bob("keymanager agent add id_test --approval always --passphrase-file pw")
        assert "uses the agent of Key Manager" in bob("keymanager agent gnupg setup --save 2>&1")
        bob("mkdir -m700 -p .ssh")
        bob("keymanager pgp export Alice --ssh > login")

    ssh = "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new localhost echo welcome"

    with subtest("Both keys log in over SSH"):
        for key in [".ssh/id_test.pub", "login"]:
            bob(f"install -m600 {key} .ssh/authorized_keys")
            assert "welcome" in bob(ssh)

    with subtest("Git signs with both keys"):
        bob("git config --global user.name Alice")
        bob("git config --global user.email alice@example.org")
        bob("keymanager git setup --ssh-key id_test --save")
        bob("keymanager git test")
        bob("git init --quiet repository")
        sign = "-c gpg.format=openpgp -c gpg.program=gpg -c user.signingkey=Alice"
        bob(f"git -C repository {sign} commit --quiet --allow-empty -S -m one")
        bob("git -C repository -c gpg.program=gpg verify-commit HEAD")

    with subtest("Programs of GnuPG use the key"):
        bob("echo hello | gpg --batch --encrypt --recipient Alice > sealed")
        assert bob("gpg --batch --decrypt sealed").strip() == "hello"
        bob("pass init Alice")
        bob("echo hunter2 | pass insert --echo mail")
        assert bob("pass show mail").strip() == "hunter2"
        # The secret never went to GnuPG.
        replacement.fail("ls /home/alice/.gnupg/private-keys-v1.d/*.key")

    with subtest("No other agent takes part"):
        for unit in ["ssh-agent.service", "gpg-agent.socket", "gpg-agent.service"]:
            replacement.fail(f"su -l alice -c 'XDG_RUNTIME_DIR=/run/user/1000 systemctl --user is-active {unit}'")
        assert "gpg` uses this agent" in bob("keymanager agent status")

    with subtest("Without the socket for other computers, the rest works"):
        extra = "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent.extra"
        bob("systemctl --user stop keymanager-agent-gnupg-extra.socket keymanager-agent.service")
        bob(f"systemd-run --user --unit taken systemd-socket-activate --accept -l {extra} cat")
        replacement.wait_until_succeeds("test -S /run/user/1000/gnupg/S.gpg-agent.extra")
        bob("keymanager agent add --pgp Alice --approval always --passphrase-file pw")
        assert bob("gpg --batch --decrypt sealed").strip() == "hello"
        assert "on other computers cannot use it" in bob("keymanager agent status")
        bob("systemctl --user stop taken.service")

    with subtest("The agent starts again when it is needed"):
        bob("keymanager agent stop")
        assert "asks for the passphrase" in bob("keymanager agent status")
  '';
}
