#!/usr/bin/env bash
# Writes the pages of the GitHub wiki into a folder: scripts/wiki.sh DIRECTORY
#
# The files in `docs` are the source. The wiki shows the file name as the title,
# so each page is named after its heading, and all links are changed to match. A
# link that leads nowhere is an error. Nothing is uploaded;
# `.github/workflows/wiki.yml` does that.
set -euo pipefail
[ $# = 1 ] || { echo "usage: $0 DIRECTORY" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "${BASH_SOURCE[0]}")/.."
repository=$(sed -n 's/^repository = "\(.*\)"/\1/p' Cargo.toml)
branch=master

# The next step deletes pages, so any other folder is refused.
if [ -n "$(ls -A "$out")" ] && [ ! -f "$out/Home.md" ]; then
  echo "error: $out is neither empty nor a wiki with a page Home" >&2
  exit 1
fi
# Pages that no longer exist in `docs` must disappear from the wiki too.
rm -f "$out"/*.md

failed=
error() {
  echo "error: $*" >&2
  failed=1
}

# The name of the page for a file such as `docs/ssh.md`.
page() {
  if [ "$1" = docs/README.md ]; then
    echo Home
  else
    sed -n '1s/^# //p' "$1" | tr ' ' '-'
  fi
}

# The anchors that GitHub gives to the headings of a file.
anchors() {
  sed -n 's/^##* //p' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9 _-]//g; s/ /-/g'
}

# One expression for sed for each file. Full addresses work on every page, also
# on the start page, whose address has one part less.
rewrite=()
for file in docs/*.md; do
  name=$(page "$file")
  [[ $name =~ ^[A-Za-z0-9,-]+$ ]] || error "$file: the first line must be a heading of plain words"
  rewrite+=(-e "s|](${file#docs/}\([)#]\)|]($repository/wiki/$name\1|g")
done

for file in docs/*.md; do
  while IFS= read -r link; do
    target=${link%%#*}
    target=docs/${target:-${file#docs/}}
    if [ ! -f "$target" ] || [[ $target != docs/*.md || $target == docs/*/* ]]; then
      error "$file: the link $link does not lead to a page in docs"
    elif [[ $link == *#* ]] && ! anchors "$target" | grep -qxF -- "${link#*#}"; then
      error "$file: $target has no heading for the link $link"
    fi
  done < <(grep -o '\]([^)]*)' "$file" | sed 's/^](//; s/)$//' | grep -v '^https\?://' || true)

  destination=$out/$(page "$file").md
  [ ! -e "$destination" ] || error "$file: another page has the same heading"
  # The wiki shows the title itself, so the heading and the empty line go.
  sed -e '1d' -e '2{/^$/d;}' "${rewrite[@]}" "$file" >"$destination"
done

{
  echo "**[Key Manager]($repository/wiki)**"
  echo
  # The list of pages, without the descriptions.
  sed -n 's/^\(- \[[^]]*\]([^)#]*\.md)\).*/\1/p' docs/README.md | sed "${rewrite[@]}"
} >"$out/_Sidebar.md"

for file in docs/*.md; do
  [ "$file" = docs/README.md ] || grep -qF "](${file#docs/})" docs/README.md ||
    error "$file: the list in docs/README.md does not contain it"
done

cat >"$out/_Footer.md" <<END
These pages are made from the folder [docs]($repository/tree/$branch/docs). Change them there:
changes in the wiki are overwritten.
END

[ -z "$failed" ]
