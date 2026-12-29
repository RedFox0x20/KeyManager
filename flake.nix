{
  description = "Key manager for SSH, OpenPGP, certificates and signing";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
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
          # Version 2 added post-quantum keys. Its own name lets the tests
          # also use minisign 0.12, which many people still have.
          minisign2 = pkgs.minisign.overrideAttrs (old: {
            pname = "minisign2";
            version = "2.0.1";
            src = pkgs.fetchFromGitHub {
              owner = "jedisct1";
              repo = "minisign";
              rev = "2.0.1";
              hash = "sha256-0QenZ45LXv8Y1Bct9tTgAblsFHpohS8855Y7Ose45lU=";
            };
            postInstall = (old.postInstall or "") + ''
              mv $out/bin/minisign $out/bin/minisign2
              rm -rf $out/share/man
            '';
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
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              rust-analyzer
              cmake
              clang
              pkg-config
              # Reference implementations used by the interoperability tests.
              openssl
              openssh
              gnupg
              sequoia-sq-pqc
              age
              minisign
              minisign2
              pebble
              git
              # For smart cards.
              pcsclite
              softhsm
              # A private bus and a terminal, for the tests of the agent.
              dbus
              util-linux
              # For the packages and the workflows.
              actionlint
              cargo-cyclonedx
              cargo-deb
              shellcheck
            ];
            buildInputs = guiLibs;
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath guiLibs;
            LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
            # A missing reference tool is an error in here, never a silent skip.
            KM_REQUIRE_INTEROP = "1";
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
