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
              pebble
              git
            ];
            buildInputs = guiLibs;
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath guiLibs;
            LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
            # A missing reference tool is an error in here, never a silent skip.
            KM_REQUIRE_INTEROP = "1";
          };
        }
      );
      packages = forAllSystems (pkgs: rec {
        default = keymanager;
        keymanager = pkgs.callPackage ./packaging/nix/package.nix { };
        keymanager-cli = keymanager.override { withGui = false; };
      });
      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
