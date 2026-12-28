{
  lib,
  stdenv,
  rustPlatform,
  cmake,
  installShellFiles,
  makeWrapper,
  libGL,
  libxkbcommon,
  wayland,
  libx11,
  libxcursor,
  libxi,
  libxrandr,
  libxcb,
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
in
rustPlatform.buildRustPackage {
  pname = "keymanager";
  version = (lib.importTOML ../../Cargo.toml).workspace.package.version;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../Cargo.toml
      ../../Cargo.lock
      ../../clippy.toml
      ../../apps
      ../../crates
      ../../packaging/linux
    ];
  };
  cargoLock.lockFile = ../../Cargo.lock;

  buildNoDefaultFeatures = !withGui;
  cargoBuildFlags = [
    "--package"
    "keymanager"
  ];
  # The reference tools for the full test suite come from the dev shell.
  cargoTestFlags = [
    "--package"
    "keymanager"
  ];

  nativeBuildInputs = [
    cmake
    installShellFiles
    makeWrapper
  ];
  # cmake is for a dependency; the project itself has no CMakeLists.txt.
  dontUseCmakeConfigure = true;

  postInstall =
    lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
      installShellCompletion --cmd keymanager \
        --bash <($out/bin/keymanager completions bash) \
        --fish <($out/bin/keymanager completions fish) \
        --zsh <($out/bin/keymanager completions zsh)
    ''
    + lib.optionalString stdenv.hostPlatform.isLinux ''
      install -Dm644 packaging/linux/keymanager-agent.service -t $out/share/systemd/user
      substituteInPlace $out/share/systemd/user/keymanager-agent.service \
        --replace-fail /usr/bin/keymanager $out/bin/keymanager
    ''
    + lib.optionalString (withGui && stdenv.hostPlatform.isLinux) ''
      install -Dm644 packaging/linux/keymanager.desktop -t $out/share/applications
      wrapProgram $out/bin/keymanager \
        --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath guiLibs}
    '';

  meta = {
    description = "Manage SSH and OpenPGP keys, certificates, signing and encryption";
    mainProgram = "keymanager";
    platforms = lib.platforms.unix;
  };
}
