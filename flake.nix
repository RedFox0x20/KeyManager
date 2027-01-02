{
  description = "Key manager for SSH, OpenPGP, certificates and signing";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (
        pkgs:
        let
          # nixpkgs builds sq with Nettle, which has no ML-KEM or ML-DSA. The
          # OpenSSL backend does, so it can check our post-quantum OpenPGP.
          sequoia-sq-pqc = pkgs.sequoia-sq.overrideAttrs (old: {
            pname = "sequoia-sq-pqc";
            cargoBuildNoDefaultFeatures = true;
            cargoBuildFeatures = [ "crypto-openssl" ];
            cargoCheckNoDefaultFeatures = true;
            cargoCheckFeatures = [ "crypto-openssl" ];
          });
          # The tests compare us with the current releases. nixpkgs still has the
          # one before; remove this when it has this version or a newer one.
          openssh-current = pkgs.openssh.overrideAttrs (old: {
            version = "10.7p2";
            src = pkgs.fetchurl {
              url = "mirror://openbsd/OpenSSH/portable/openssh-10.7p2.tar.gz";
              hash = "sha256-FvkQB64LlzC6+qLV8uzwheA+gV0sQoPDJbS/uyDRJGA=";
            };
            # This release contains the change already.
            patches = builtins.filter (
              patch: !pkgs.lib.hasInfix "auth-passwd-include-stdlib" (toString patch)
            ) old.patches;
          });
          sk-dummy = pkgs.callPackage ./packaging/nix/sk-dummy.nix { };
          # Loaded with dlopen by winit, wgpu and glow.
          guiLibs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux (
            with pkgs;
            [
              libGL
              libxkbcommon
              vulkan-loader
              wayland
              libx11
              libxcursor
              libxi
              libxrandr
              libxcb
            ]
          );
          # What compiles the program, and what scripts/lint.sh needs.
          lintTools = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            cmake
            clang
            pkg-config
            # For smart cards.
            pcsclite
            git
            actionlint
            cargo-about
            jq
            shellcheck
            shfmt
          ];
          LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
        in
        {
          # Only for scripts/lint.sh. CI does not wait for the other tools there.
          lint = pkgs.mkShell {
            packages = lintTools;
            buildInputs = guiLibs;
            inherit LIBCLANG_PATH;
          };
          default = pkgs.mkShell {
            packages =
              with pkgs;
              lintTools
              ++ [
                rust-analyzer
                # Reference implementations used by the interoperability tests.
                # For these two, the usual packages of nixpkgs are older branches.
                openssl_4_1
                gnupg_25_experimental
                openssh-current
                sequoia-sq-pqc
                age
                minisign
                pebble
                softhsm
                # A private bus and a terminal, for the tests of the agent.
                dbus
                util-linux
                # For the packages and the workflows.
                cargo-audit
                cargo-cyclonedx
                gh
              ]
              # Only for Linux, and broken elsewhere.
              ++ lib.optionals stdenv.hostPlatform.isLinux [ cargo-deb ];
            buildInputs = guiLibs;
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath guiLibs;
            inherit LIBCLANG_PATH;
            # The cache of Nix does not have these, and compiling them takes minutes. CI
            # keeps them; anything else that is changed here belongs in this list too.
            passthru.ownTools = pkgs.linkFarmFromDrvs "own-tools" [
              sequoia-sq-pqc
              openssh-current.dev
              sk-dummy
            ];
            # A missing reference tool is an error in here, never a silent skip.
            KM_REQUIRE_INTEROP = "1";
            # Many systems still have this version, so the tests with GnuPG run with it
            # too. `scripts/test.sh gnupg-2.4` checks that it is that one.
            KM_GNUPG_2_4 = "${pkgs.gnupg}/bin";
            # A security key in software, for the tests.
            KM_SK_DUMMY = "${sk-dummy}/lib/sk-dummy.so";
            # A PKCS#11 token in software.
            KM_SOFTHSM = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
          };
        }
      );
      packages = forAllSystems (pkgs: rec {
        default = keymanager;
        keymanager = pkgs.callPackage ./packaging/nix/package.nix { };
        keymanager-cli = keymanager.override { withGui = false; };
        # For developers: in debug mode, and with the tests.
        keymanager-debug = keymanager.override { debug = true; };
      });
      overlays.default = final: _: {
        keymanager = final.callPackage ./packaging/nix/package.nix { };
        keymanager-cli = final.keymanager.override { withGui = false; };
      };
      nixosModules.default = import ./packaging/nix/nixos-module.nix self;
      homeManagerModules.default = import ./packaging/nix/home-manager-module.nix self;
      checks = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: {
        nixos = import ./packaging/nix/test.nix {
          inherit self;
          pkgs = nixpkgs.legacyPackages.${system};
        };
      });
      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
