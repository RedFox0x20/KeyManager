{
  lib,
  stdenv,
  rustPlatform,
  cmake,
  makeWrapper,
  pkg-config,
  libGL,
  libxkbcommon,
  wayland,
  libx11,
  libxcursor,
  libxi,
  libxrandr,
  libxcb,
  pcsclite,
  withGui ? true,
}:

let
  # Loaded with dlopen, so the linker does not record them.
  guiLibs = [
    libGL
    libxkbcommon
    wayland
    libx11
    libxcursor
    libxi
    libxrandr
    libxcb
  ];
  canRun = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
in
rustPlatform.buildRustPackage {
  pname = if withGui then "keymanager" else "keymanager-cli";
  version = (lib.importTOML ../../Cargo.toml).workspace.package.version;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../Cargo.toml
      ../../Cargo.lock
      ../../clippy.toml
      ../../LICENSE
      ../../apps
      ../../crates
      ../../packaging/icons
      ../../packaging/linux
      ../../packaging/stage.sh
    ];
  };
  cargoLock.lockFile = ../../Cargo.lock;

  buildNoDefaultFeatures = !withGui;
  cargoBuildFlags = [
    "--package"
    "keymanager"
  ];
  # The tests would compile everything of ours again in release mode. They run in
  # the dev shell instead, which also has the reference tools: `scripts/test.sh`.
  doCheck = false;

  nativeBuildInputs = [
    cmake
    makeWrapper
    pkg-config
  ];
  buildInputs = lib.optional stdenv.hostPlatform.isLinux pcsclite;
  # cmake is for a dependency; the project itself has no CMakeLists.txt.
  dontUseCmakeConfigure = true;

  # nixpkgs asks for its own copy of AWS-LC. Its version may lack the
  # post-quantum functions that Cargo.lock expects, so build the matching one.
  preBuild = "unset AWS_LC_SYS_USE_SYSTEM";

  # Completions and manual pages come from the program itself.
  postInstall =
    lib.optionalString canRun ''
      bash packaging/stage.sh $out/bin $out $out
    ''
    + lib.optionalString (withGui && stdenv.hostPlatform.isLinux) ''
      wrapProgram $out/bin/keymanager \
        --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath guiLibs}
    '';

  meta = {
    description = "Manage SSH and OpenPGP keys, certificates, signing and encryption";
    # The second one is for the font of the graphical interface.
    license = [ lib.licenses.mit ] ++ lib.optional withGui lib.licenses.ofl;
    mainProgram = "keymanager";
    platforms = lib.platforms.unix;
  };
}
