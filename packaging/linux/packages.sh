#!/usr/bin/env bash
# Builds the packages for Linux: tarballs, .deb, .rpm and AppImage.
#
#   packaging/linux/packages.sh [tarball|cli|deb|rpm|appimage]...
#
# Without arguments it builds all of them. The results are in target/packages.
# Needs cargo-deb, cargo-generate-rpm and appimagetool for the formats of the
# same names. Set SKIP_BUILD=1 to package programs that are built already.
# shellcheck source=packaging/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

[ $# -gt 0 ] || set -- tarball cli deb rpm appimage
# Cargo.toml names the files by this path, wherever cargo builds.
stage=$root/target/stage
arch=$(uname -m)

prepare() {
  [ -n "${SKIP_BUILD:-}" ] || build
  require_portable "$target/release/keymanager"
  rm -rf "$stage"
  "$root/packaging/stage.sh" "$target/release" "$stage"
}

# Packs a directory so that the same input gives the same file.
pack() {
  local name=$1 directory=$2
  tar --create --gzip --file "$output/$name.tar.gz" --directory "$(dirname "$directory")" \
    --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" "$(basename "$directory")"
}

tarball() {
  local directory=$target/tarball/keymanager-$version
  rm -rf "$directory"
  mkdir -p "$(dirname "$directory")"
  cp -r "$stage" "$directory"
  pack "keymanager-$version-linux-$arch" "$directory"
}

# For servers: only the command line, built separately.
cli() {
  local directory=$target/tarball/keymanager-cli-$version
  [ -n "${SKIP_BUILD:-}" ] || build --no-default-features --target-dir "$target/cli"
  require_portable "$target/cli/release/keymanager"
  rm -rf "$directory"
  "$root/packaging/stage.sh" "$target/cli/release" "$directory"
  pack "keymanager-cli-$version-linux-$arch" "$directory"
}

deb() {
  (cd "$root" && cargo deb --package keymanager --no-build --no-strip --output "$output/")
}

rpm() {
  local options=()
  # The format demands a licence, and the project has not chosen one yet.
  if ! grep -q "^license" "$root/apps/keymanager/Cargo.toml"; then
    options=(--set-metadata 'license = "LicenseRef-Not-Chosen-Yet"')
  fi
  (cd "$root" && cargo generate-rpm --package apps/keymanager --target-dir "$target" \
    --output "$output/" "${options[@]}")
}

appimage() {
  local directory=$target/AppDir
  rm -rf "$directory"
  mkdir -p "$directory"
  cp -r "$stage" "$directory/usr"
  # The services would point into the image, which is mounted only while it runs.
  rm -r "$directory/usr/lib/systemd" "$directory/usr/share/keymanager"
  install -m755 "$root/packaging/appimage/AppRun" "$directory/AppRun"
  cp "$directory/usr/share/applications/keymanager.desktop" "$directory/"
  cp "$directory/usr/share/icons/hicolor/256x256/apps/keymanager.png" "$directory/"
  ln -s keymanager.png "$directory/.DirIcon"
  # The smart card library is the only one that many systems lack.
  local library
  library=$(ldd "$directory/usr/bin/keymanager" | awk '/libpcsclite/ { print $3 }')
  if [ -n "$library" ]; then
    mkdir -p "$directory/usr/lib"
    cp "$library" "$directory/usr/lib/"
  fi
  if [ -n "${APPDIR_ONLY:-}" ]; then
    return
  fi
  # Without a file for the runtime, the tool downloads the latest one.
  ARCH=$arch appimagetool --no-appstream \
    ${APPIMAGE_RUNTIME:+--runtime-file "$APPIMAGE_RUNTIME"} "$directory" \
    "$output/keymanager-$version-$arch.AppImage"
}

if [ "$*" != cli ]; then
  prepare
fi
for format in "$@"; do
  case $format in
    tarball | cli | deb | rpm | appimage) "$format" ;;
    *)
      echo "error: unknown format $format" >&2
      exit 2
      ;;
  esac
done
ls -l "$output"
